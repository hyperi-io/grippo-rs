// Project:   grippo
// File:      crates/grippo/examples/instr_find_agree.rs
// Purpose:   What making `find` give `find_all`'s answer on a broken record adds to a read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `hit` reads a key the record holds. `miss` reads a key only a nested object
//! holds, so the read runs and finds no root member, and `wrong` reads a path
//! below a scalar. The `-utf8` and `-closed` arms add the check
//! that makes `find` say `Malformed` where `find_all` does: the record isn't
//! UTF-8, or doesn't end as an object does.
//!
//! `batch3` reads 3 root keys spread over the record through one stage that calls `fill` first, and
//! `alone3` reads the same 3 with a `find` each. `batch8` and `alone8` do the
//! same for 8. Their arms are named for the least record size in bytes they
//! read.
//!
//! `{set}-{pick}-{reader}` reads a few root keys of the widest corpus records (`wide`, `wideN` with
//! a second root member, and `4k`) through `find` and each reader a developer would reach for:
//! sonic-rs `get`, `get_many` and a `Value` tree, and a `serde_json` tree. The picks are the first
//! and last four root keys, the first and last key alone, an absent key below the first or the
//! last root key (`belowf`, `belowl`), and the last key of a record with a control byte halfway
//! (`broken`). `find`, sonic-rs `get` and a sonic-rs `Value` read the first member of a repeated
//! key, and `get_many` and `serde_json` the last. Each arm checks at setup what its reader gives on
//! a repeated parent key past 4,096 bytes, and only a reader that gives `find`'s answer there can
//! gate a `find` row.
//!
//! `reg{N}-k{K}-eager` and `-lazy` register a set of N paths and ask a record
//! for K of them, through a stage that calls `fill` first (eager) and one that
//! finds each slot asked for (lazy, as raw JSON does). The K asked are root
//! keys the record holds and the rest are keys no record holds. `build-{N}`
//! builds a set of N distinct root keys.
//!
//! `cold-reads-{N}` registers N root paths (8 or 250 or 1000), 8 of them keys of one 2 to
//! 4 KiB corpus record, builds the set and reads those 8 through a stage that calls `fill`
//! first, as a short-lived job does. At 8, `-sonic` reads the same paths with a sonic-rs `get`
//! each, which has nothing to build. Past 8, `-sonic-each` asks sonic-rs all N with a `get`
//! each. `-sonic-many` asks all N in one `get_many` pass. Setup holds each to the bytes of
//! the 8 values grippo reads, and grippo to the bytes sonic-rs reads.
//! `warm-reads-fill-{N}` is the fill alone on a set built in setup. `cold-*-first` is the
//! first call of a fresh process, a static's one-time init included: read it at `N` of 1.
//! The record is a named corpus file read with std alone, so that call is the first grippo
//! code a `cold-*-first` process runs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
use grippo_testkit::json_fields;
#[path = "common/cold.rs"]
mod cold;
#[path = "common/instr.rs"]
mod instr;

use std::ops::{Range, RangeInclusive};
use std::process::ExitCode;

use grippo::record::ReadPlan;
use grippo::record::{Found, Json, Miss, Reads, Record, Slot};
use instr::{Arm, Iteration};
use sonic_rs::{JsonValueTrait, PointerTree};

/// A corpus JSON record: its bytes, the top-level key of its middle field, the
/// top-level key of a scalar field, a key found only below the root, and its
/// root keys.
type Case = (Vec<u8>, String, Option<String>, Option<String>, Vec<String>);

/// The corpus JSON records with `range` fields, the widest first.
fn records(range: &RangeInclusive<usize>) -> Vec<Case> {
    let mut all: Vec<(usize, Case)> = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let Some(fields) = json_fields::fields(r.bytes) else {
            return;
        };
        let Some(middle) = fields.get(fields.len() / 2) else {
            return;
        };
        if !range.contains(&fields.len()) {
            return;
        }
        let Some(members) = json_fields::members(r.bytes) else {
            return;
        };
        let root_keys: Vec<String> = members.iter().map(|(k, _)| k.clone()).collect();
        let number = members
            .iter()
            .find(|(_, v)| !v.get().starts_with(['{', '[']))
            .map(|(k, _)| k.clone());
        let nested = members
            .iter()
            .find_map(|(_, v)| below_root(v))
            .filter(|k| !root_keys.contains(k));
        all.push((
            fields.len(),
            (
                r.bytes.to_vec(),
                middle.top().to_owned(),
                number,
                nested,
                root_keys,
            ),
        ));
    });
    all.sort_by_key(|r| std::cmp::Reverse(r.0));
    all.into_iter().map(|(_, case)| case).collect()
}

/// The first key a value holds at any depth, in document order.
fn below_root(value: &serde_json::value::RawValue) -> Option<String> {
    let text = value.get();
    if text.starts_with('{') {
        return json_fields::members(text.as_bytes())?
            .into_iter()
            .next()
            .map(|(k, _)| k);
    }
    let items: Vec<&serde_json::value::RawValue> = serde_json::from_str(text).ok()?;
    items.into_iter().find_map(below_root)
}

#[derive(Clone, Copy)]
enum Read {
    Hit,
    Miss,
    Wrong,
}

#[derive(Clone, Copy)]
enum Check {
    Plain,
    Utf8,
    Closed,
    /// Through a plan built once, as a `Reads` set reads.
    Planned,
}

/// The widest 16 corpus records with `range` fields that `read` can read.
fn fitting(range: &RangeInclusive<usize>, read: Read) -> Vec<Case> {
    records(range)
        .into_iter()
        .filter(|(_, _, number, nested, _)| match read {
            Read::Hit => true,
            Read::Miss => nested.is_some(),
            Read::Wrong => number.is_some(),
        })
        .take(16)
        .collect()
}

fn arm(name: &'static str, range: RangeInclusive<usize>, read: Read, check: Check) -> Arm {
    Arm::new(name, move || {
        let recs = fitting(&range, read);
        let plans: Vec<ReadPlan> = recs
            .iter()
            .map(|(_, key, number, nested, _)| {
                let path: Vec<String> = match read {
                    Read::Hit => vec![key.clone()],
                    Read::Miss => vec![nested.clone().unwrap()],
                    Read::Wrong => vec![number.clone().unwrap(), "x".to_owned()],
                };
                ReadPlan::new(&[&path])
            })
            .collect();
        Box::new(move |i: usize| {
            let at = i % recs.len();
            let (bytes, key, number, nested, _) = &recs[at];
            let json = Json::new(bytes);
            let got = if matches!(check, Check::Planned) {
                json.find_planned(&plans[at], 0)
            } else {
                match read {
                    Read::Hit => json.find(&[key.as_str()]),
                    Read::Miss => json.find(&[nested.as_deref().unwrap()]),
                    Read::Wrong => json.find(&[number.as_deref().unwrap(), "x"]),
                }
            };
            let got = match (got, check) {
                (Err(Miss::MissingRoot | Miss::MissingField), Check::Utf8)
                    if std::str::from_utf8(bytes).is_err() =>
                {
                    Err(Miss::Malformed)
                }
                (Err(Miss::WrongParentType), Check::Closed) if !Json::is_closed(bytes) => {
                    Err(Miss::Malformed)
                }
                (got, _) => got,
            };
            u64::from(got.is_ok())
        }) as Iteration
    })
}

/// The most paths an arm of [`many`] reads.
const MOST: usize = 8;

/// `n` root keys spread over the record, the first and the last among them.
fn spread(keys: &[String], n: usize) -> Vec<&str> {
    (0..n)
        .map(|k| keys[k * (keys.len() - 1) / (n - 1)].as_str())
        .collect()
}

/// Up to 16 corpus records of `size` bytes with at least [`MOST`] root keys.
fn sized(size: &Range<usize>) -> Vec<Case> {
    records(&(0..=usize::MAX))
        .into_iter()
        .filter(|c| size.contains(&c.0.len()) && c.4.len() >= MOST)
        .take(16)
        .collect()
}

/// `n` root keys of each record of `size` bytes read through one stage, or
/// with a `find` each where `batch` is off.
fn many(name: &'static str, size: Range<usize>, n: usize, batch: bool) -> Arm {
    Arm::new(name, move || {
        let recs = sized(&size);
        // The keys differ from record to record, so each record has its own set.
        let sets: Vec<(Reads, Vec<Slot>)> = recs
            .iter()
            .map(|(.., roots)| {
                let mut builder = Reads::builder();
                let slots = spread(roots, n)
                    .into_iter()
                    .map(|k| builder.path(&[k]))
                    .collect();
                (builder.build(), slots)
            })
            .collect();
        // Each record's keys, picked in setup so the count holds no allocation of the bench's.
        let keys: Vec<Vec<String>> = recs
            .iter()
            .map(|(.., roots)| spread(roots, n).into_iter().map(str::to_owned).collect())
            .collect();
        Box::new(move |i: usize| {
            let at = i % recs.len();
            let json = Json::new(&recs[at].0);
            let mut found = 0;
            if batch {
                let (reads, slots) = &sets[at];
                let mut frame: [Found<&str>; MOST] = [None; MOST];
                let mut stage = reads.stage(json, &mut frame[..n]);
                stage.fill();
                for slot in slots {
                    found += u64::from(stage.at(*slot).is_ok());
                }
            } else {
                for key in &keys[at] {
                    found += u64::from(json.find(&[key.as_str()]).is_ok());
                }
            }
            found
        }) as Iteration
    })
}

/// The registered set sizes of the [`registered`] arms.
const SET_SIZES: [usize; 11] = [2, 3, 4, 6, 8, 12, 16, 24, 32, 64, 512];

/// The `k` root keys a record is asked for: the one in the middle for 1, else
/// `k` spread over the record.
fn asked(roots: &[String], k: usize) -> Vec<&str> {
    if k == 1 {
        vec![roots[roots.len() / 2].as_str()]
    } else {
        spread(roots, k.min(roots.len()))
    }
}

/// A set of `n` paths and the record's `k` asks of it. The first `k` paths are
/// root keys the record holds where it has them, and the rest are keys no record
/// holds. `eager` reads the set with the first ask, and else each slot is found.
fn registered(name: String, size: Range<usize>, n: usize, k: usize, eager: bool) -> Arm {
    Arm::new(name, move || {
        let recs: &'static [Case] = Vec::leak(sized(&size));
        let sets: Vec<(Reads, Vec<Slot>)> = recs
            .iter()
            .map(|(.., roots)| {
                let mut builder = Reads::builder();
                let mut slots: Vec<Slot> = asked(roots, k)
                    .into_iter()
                    .map(|key| builder.path(&[key]))
                    .collect();
                for i in 0..n - slots.len() {
                    let pad = builder.path(&[format!("zz_absent_{i}")]);
                    if slots.len() < k {
                        slots.push(pad);
                    }
                }
                (builder.build(), slots)
            })
            .collect();
        let mut frame: Vec<Found<&'static str>> = vec![None; n];
        // A plan's first lookup builds what a lookup alone uses, once for the plan's life.
        if !eager {
            for (rec, (reads, slots)) in recs.iter().zip(&sets) {
                let mut stage = reads.stage(Json::new(&rec.0), &mut frame);
                for slot in slots {
                    let _ = stage.at(*slot);
                }
            }
        }
        Box::new(move |i: usize| {
            let at = i % recs.len();
            let json = Json::new(&recs[at].0);
            let (reads, slots) = &sets[at];
            let mut found = 0;
            let mut stage = reads.stage(json, &mut frame);
            if eager {
                stage.fill();
            }
            for slot in slots {
                found += u64::from(stage.at(*slot).is_ok());
            }
            found
        }) as Iteration
    })
}

/// A set of `n` distinct root keys built from scratch.
fn build(name: String, n: usize) -> Arm {
    Arm::new(name, move || {
        let keys: Vec<String> = (0..n).map(|i| format!("root_key_{i:05}")).collect();
        Box::new(move |_| {
            let mut builder = Reads::builder();
            for key in &keys {
                builder.path(&[key.as_str()]);
            }
            u64::try_from(builder.build().len()).unwrap()
        }) as Iteration
    })
}

/// The corpus records a wide row asks of: the widest with at least 100 fields, those with a second
/// root member, and the records of 4 KB or more.
fn wide_records(set: &str) -> Vec<Case> {
    match set {
        "wide" => records(&(100..=usize::MAX)).into_iter().take(16).collect(),
        "wideN" => records(&(100..=usize::MAX))
            .into_iter()
            .filter(|c| c.4.len() >= 2)
            .take(16)
            .collect(),
        _ => sized(&(4096..16384)),
    }
}

/// A key no record holds.
const ABSENT: &str = "zz_absent_key_zz";

/// What a wide row asks of each record.
#[derive(Clone, Copy)]
struct Pick {
    name: &'static str,
    /// The keys come from the end of the record, and else from the front.
    back: bool,
    /// How many root keys.
    n: usize,
    /// Each key is asked for with [`ABSENT`] below it.
    below: bool,
    /// The record has a control byte halfway.
    broken: bool,
}

const PICKS: [Pick; 7] = [
    Pick {
        name: "first4",
        back: false,
        n: 4,
        below: false,
        broken: false,
    },
    Pick {
        name: "get1f",
        back: false,
        n: 1,
        below: false,
        broken: false,
    },
    Pick {
        name: "get1l",
        back: true,
        n: 1,
        below: false,
        broken: false,
    },
    Pick {
        name: "last4",
        back: true,
        n: 4,
        below: false,
        broken: false,
    },
    Pick {
        name: "belowf",
        back: false,
        n: 1,
        below: true,
        broken: false,
    },
    Pick {
        name: "belowl",
        back: true,
        n: 1,
        below: true,
        broken: false,
    },
    Pick {
        name: "broken",
        back: true,
        n: 1,
        below: false,
        broken: true,
    },
];

/// Up to `n` distinct root keys the lone read takes, from the front or the back: not empty, with no quote, slash, escape or control byte.
fn root_keys(roots: &[String], back: bool, n: usize) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for key in roots {
        let plain = !key.is_empty()
            && !key
                .bytes()
                .any(|b| matches!(b, b'"' | b'\\' | b'/') || b < 0x20);
        if plain && !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    if back {
        keys.split_off(keys.len().saturating_sub(n))
    } else {
        keys.truncate(n);
        keys
    }
}

/// The record with a control byte after the first comma past its middle.
fn broken(bytes: &[u8]) -> Vec<u8> {
    let mid = bytes.len() / 2;
    let at = bytes[mid..]
        .iter()
        .position(|&b| b == b',')
        .map_or(bytes.len() - 1, |p| mid + p + 1);
    let mut out = bytes.to_vec();
    out.insert(at, 0x01);
    out
}

/// What a wide row reads a record with.
#[derive(Clone, Copy, Debug)]
enum Reader {
    /// `find` through one stage that fills first.
    Find,
    /// sonic-rs `get`.
    SonicGet,
    /// sonic-rs `get_many`.
    SonicMany,
    /// A sonic-rs `Value` tree, then `get`.
    SonicValue,
    /// A `serde_json` `Value` tree, then `get`.
    Serde,
}

impl Reader {
    const ALL: [Self; 5] = [
        Self::Find,
        Self::SonicGet,
        Self::SonicMany,
        Self::SonicValue,
        Self::Serde,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Find => "find",
            Self::SonicGet => "sonic",
            Self::SonicMany => "many",
            Self::SonicValue => "value",
            Self::Serde => "serde",
        }
    }

    /// Whether this reader gives `find`'s answer on a repeated parent key, so its rows can gate a
    /// `find` row. `check_repeated_parent` holds that at setup.
    const fn comparable(self) -> bool {
        matches!(self, Self::Find | Self::SonicGet | Self::SonicValue)
    }

    /// The raw text of `path` in `bytes`.
    fn answer(self, bytes: &[u8], path: &[&str]) -> Option<String> {
        match self {
            Self::Find => Json::new(bytes).find(path).ok().map(str::to_owned),
            Self::SonicGet => sonic_rs::get(bytes, path)
                .ok()
                .map(|v| v.as_raw_str().to_owned()),
            Self::SonicMany => {
                let mut tree = PointerTree::new();
                tree.add_path(path);
                let found = sonic_rs::get_many(bytes, &tree).ok()?;
                found.into_iter().next()?.map(|v| v.as_raw_str().to_owned())
            }
            Self::SonicValue => {
                let tree: sonic_rs::Value = sonic_rs::from_slice(bytes).ok()?;
                path.iter()
                    .try_fold(&tree, |at, k| at.get(*k))
                    .map(ToString::to_string)
            }
            Self::Serde => {
                let tree: serde_json::Value = serde_json::from_slice(bytes).ok()?;
                path.iter()
                    .try_fold(&tree, |at, k| at.get(*k))
                    .map(ToString::to_string)
            }
        }
    }

    /// Reads a record that repeats a parent key past 4,096 bytes, the first `a` lacking the key
    /// below it. A comparable reader must give `find`'s answer, which is a miss. Set
    /// `FIND_DUP_SHOW` to print what every reader gives.
    fn check_repeated_parent(self) {
        let pad = "x".repeat(5_000);
        let record = format!(r#"{{"a":{{"x":1}},"pad":"{pad}","a":{{"b":2}}}}"#).into_bytes();
        let path = ["a", "b"];
        let want = Self::Find.answer(&record, &path);
        assert!(
            want.is_none(),
            "find reads the first repeated parent: {want:?}"
        );
        if self.comparable() {
            assert_eq!(
                self.answer(&record, &path),
                want,
                "{self:?} must give find's answer"
            );
        }
        if matches!(self, Self::Find) && std::env::var_os("FIND_DUP_SHOW").is_some() {
            for reader in Self::ALL {
                eprintln!("DUP {reader:?} gives {:?}", reader.answer(&record, &path));
            }
        }
    }
}

/// One wide row: `reader` asks `pick` of each record of `set`.
fn wide_row(set: &'static str, pick: Pick, reader: Reader) -> Arm {
    Arm::new(
        format!("{set}-{}-{}", pick.name, reader.label()),
        move || {
            reader.check_repeated_parent();
            let recs: &'static [Case] = Vec::leak(
                wide_records(set)
                    .into_iter()
                    .map(|mut c| {
                        if pick.broken {
                            c.0 = broken(&c.0);
                        }
                        c
                    })
                    .collect(),
            );
            // Each record's paths, one for each key asked.
            let paths: Vec<Vec<Vec<&'static str>>> = recs
                .iter()
                .map(|c| {
                    root_keys(&c.4, pick.back, pick.n)
                        .into_iter()
                        .map(|k| {
                            let mut path: Vec<&'static str> = vec![Box::leak(k.into_boxed_str())];
                            if pick.below {
                                path.push(ABSENT);
                            }
                            path
                        })
                        .collect()
                })
                .collect();
            let len = |raw: &str| raw.len() as u64;
            match reader {
                Reader::Find => {
                    let plans: Vec<(Reads, Vec<Slot>)> = paths
                        .iter()
                        .map(|ps| {
                            let mut builder = Reads::builder();
                            let slots = ps.iter().map(|p| builder.path(p)).collect();
                            (builder.build(), slots)
                        })
                        .collect();
                    Box::new(move |i: usize| {
                        let at = i % recs.len();
                        let (reads, slots) = &plans[at];
                        let mut frame: [Found<&str>; 4] = [None; 4];
                        let mut stage = reads.stage(Json::new(&recs[at].0), &mut frame);
                        stage.fill();
                        slots
                            .iter()
                            .map(|s| stage.at(*s).map_or(1, len))
                            .sum::<u64>()
                    }) as Iteration
                }
                Reader::SonicGet => Box::new(move |i: usize| {
                    let at = i % recs.len();
                    let bytes = recs[at].0.as_slice();
                    paths[at]
                        .iter()
                        .map(|p| sonic_rs::get(bytes, p).map_or(1, |v| len(v.as_raw_str())))
                        .sum::<u64>()
                }) as Iteration,
                Reader::SonicMany => {
                    let trees: Vec<PointerTree> = paths
                        .iter()
                        .map(|ps| {
                            let mut tree = PointerTree::new();
                            for p in ps {
                                tree.add_path(p);
                            }
                            tree
                        })
                        .collect();
                    Box::new(move |i: usize| {
                        let at = i % recs.len();
                        sonic_rs::get_many(recs[at].0.as_slice(), &trees[at]).map_or(1, |found| {
                            found
                                .iter()
                                .flatten()
                                .map(|v| len(v.as_raw_str()))
                                .sum::<u64>()
                        })
                    }) as Iteration
                }
                Reader::SonicValue => Box::new(move |i: usize| {
                    let at = i % recs.len();
                    let Ok(tree) = sonic_rs::from_slice::<sonic_rs::Value>(&recs[at].0) else {
                        return 1;
                    };
                    paths[at]
                        .iter()
                        .map(|p| u64::from(p.iter().try_fold(&tree, |at, k| at.get(*k)).is_some()))
                        .sum::<u64>()
                }) as Iteration,
                Reader::Serde => Box::new(move |i: usize| {
                    let at = i % recs.len();
                    let Ok(tree) = serde_json::from_slice::<serde_json::Value>(&recs[at].0) else {
                        return 1;
                    };
                    paths[at]
                        .iter()
                        .map(|p| u64::from(p.iter().try_fold(&tree, |at, k| at.get(*k)).is_some()))
                        .sum::<u64>()
                }) as Iteration,
            }
        },
    )
}

/// The corpus file the `cold-reads-*` arms read: a JSON record of 3 KiB with 13 root keys, the
/// one of 2 to 4 KiB with the most fields. It is named so that no grippo code runs to find it.
const COLD_RECORD: (&str, &str) = (
    "cloudevents-audit",
    "examples/structured/audit/LogEntryData-bigqueryjobcompleted.json",
);

/// The keys of the root object of `json` in order, from a scan of its strings and nesting.
fn scan_root_keys(json: &[u8]) -> Vec<String> {
    let (mut keys, mut depth, mut i) = (Vec::new(), 0_usize, 0);
    while i < json.len() {
        match json[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b'"' => {
                let start = i + 1;
                i = start;
                while i < json.len() && json[i] != b'"' {
                    i += if json[i] == b'\\' { 2 } else { 1 };
                }
                let after = json.get(i + 1..).unwrap_or_default();
                let key = after.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b':');
                if depth == 1 && key {
                    keys.push(
                        String::from_utf8_lossy(&json[start..i.min(json.len())]).into_owned(),
                    );
                }
            }
            _ => {}
        }
        i += 1;
    }
    keys
}

/// [`COLD_RECORD`], leaked, and 8 of its root keys. Std alone reads it, so a `-first` arm's
/// call is the first grippo code its process runs.
fn cold_record() -> (&'static [u8], Vec<&'static str>) {
    let bytes: &'static [u8] = Vec::leak(corpus::file_bytes(COLD_RECORD.0, COLD_RECORD.1));
    let roots: &'static [String] = Vec::leak(scan_root_keys(bytes));
    assert!(
        roots.len() >= MOST,
        "{COLD_RECORD:?} has fewer than {MOST} root keys"
    );
    (bytes, spread(roots, MOST))
}

/// The values a read found as one number, each digest in turn and 0 for a key it found none of.
fn found_digest(values: impl Iterator<Item = Option<u64>>) -> u64 {
    values.fold(0, |hash, value| {
        hash.wrapping_mul(31).wrapping_add(value.unwrap_or(0))
    })
}

/// The digest of a value's JSON text.
fn value_digest(text: &str) -> u64 {
    cold::digest(text.as_bytes())
}

/// The digest of the value sonic-rs finds at the root key `key`.
fn sonic_digest(bytes: &[u8], key: &str) -> Option<u64> {
    sonic_rs::get_from_slice(bytes, &[key])
        .ok()
        .map(|found| value_digest(found.as_raw_str()))
}

/// The absent root keys that pad a set of `n` paths past the 8 the job reads.
fn absent_keys(n: usize) -> Vec<String> {
    (0..n - MOST).map(|i| format!("zz_absent_{i}")).collect()
}

/// A set of `n` root paths, 8 of them keys of the record, built from their text, then the
/// record read through a stage that calls `fill`, as a digest of the 8 values found.
fn grippo_reads(n: usize) -> cold::Call {
    let (bytes, keys) = cold_record();
    let absent = absent_keys(n);
    Box::new(move || {
        let mut builder = Reads::builder();
        let slots: Vec<Slot> = keys.iter().map(|k| builder.path(&[*k])).collect();
        for key in &absent {
            builder.path(&[key.as_str()]);
        }
        let reads = builder.build();
        let mut frame: Vec<Found<&str>> = vec![None; n];
        let mut stage = reads.stage(Json::new(bytes), &mut frame);
        stage.fill();
        found_digest(slots.iter().map(|s| stage.at(*s).ok().map(value_digest)))
    })
}

/// The `cold-reads-*` arms: a set of `n` root paths built and one record read through it,
/// beside sonic-rs asked the same `n` paths. Setup holds each sonic-rs arm to the values grippo
/// reads and grippo to the values sonic-rs reads.
fn cold_arms(arms: &mut Vec<Arm>) {
    for n in [8, 250, 1000] {
        let name = format!("cold-reads-{n}");
        let want = cold::want(move || grippo_reads(n)());
        let theirs = cold::want(move || {
            let (bytes, keys) = cold_record();
            found_digest(keys.iter().map(|k| sonic_digest(bytes, k)))
        });
        cold::push_with(arms, &name, Some(theirs), move || grippo_reads(n));
        if n == MOST {
            // The 8 paths grippo registers, a `get` each.
            cold::push_with(
                arms,
                &format!("{name}-sonic"),
                Some(want.clone()),
                move || {
                    let (bytes, keys) = cold_record();
                    Box::new(move || found_digest(keys.iter().map(|k| sonic_digest(bytes, k))))
                },
            );
        } else {
            // Every one of the N paths asked of sonic-rs, a `get` each.
            cold::push_with(
                arms,
                &format!("{name}-sonic-each"),
                Some(want.clone()),
                move || {
                    let (bytes, keys) = cold_record();
                    let absent = absent_keys(n);
                    Box::new(move || {
                        let hit = found_digest(keys.iter().map(|k| sonic_digest(bytes, k)));
                        let miss: u64 = absent
                            .iter()
                            .map(|k| {
                                u64::from(sonic_rs::get_from_slice(bytes, &[k.as_str()]).is_ok())
                            })
                            .sum();
                        hit.wrapping_add(miss)
                    })
                },
            );
        }
        // Every one of the N paths in one sonic-rs `get_many` pass.
        cold::push_with(arms, &format!("{name}-sonic-many"), Some(want), move || {
            let (bytes, keys) = cold_record();
            let absent = absent_keys(n);
            Box::new(move || {
                let mut tree = sonic_rs::PointerTree::new();
                for key in &keys {
                    tree.add_path([*key]);
                }
                for key in &absent {
                    tree.add_path([key.as_str()]);
                }
                let got = sonic_rs::get_many(bytes, &tree).unwrap();
                let hit = found_digest(
                    got.iter()
                        .take(MOST)
                        .map(|v| v.as_ref().map(|v| value_digest(v.as_raw_str()))),
                );
                hit.wrapping_add(got.iter().skip(MOST).filter(|v| v.is_some()).count() as u64)
            })
        });
    }
    // The fill alone, on a set built in setup. Its frame is allocated in the count, as the cold
    // arms allocate theirs, so a cold arm less this one is the build.
    for n in [8, 250, 1000] {
        let name = format!("warm-reads-fill-{n}");
        arms.push(Arm::new(name.clone(), move || -> Iteration {
            let (bytes, keys) = cold_record();
            let mut builder = Reads::builder();
            let slots: Vec<Slot> = keys.iter().map(|k| builder.path(&[*k])).collect();
            for key in absent_keys(n) {
                builder.path(&[key.as_str()]);
            }
            let reads = builder.build();
            let call = move || {
                let mut frame: Vec<Found<&str>> = vec![None; n];
                let mut stage = reads.stage(Json::new(bytes), &mut frame);
                stage.fill();
                found_digest(slots.iter().map(|s| stage.at(*s).ok().map(value_digest)))
            };
            assert_eq!(call(), grippo_reads(n)(), "{name}");
            Box::new(move |_| call())
        }));
        // One sonic-rs `get_many` over the same paths, on a tree built in setup.
        let name = format!("warm-reads-many-{n}");
        arms.push(Arm::new(name.clone(), move || -> Iteration {
            let (bytes, keys) = cold_record();
            let mut tree = sonic_rs::PointerTree::new();
            for key in &keys {
                tree.add_path([*key]);
            }
            for key in absent_keys(n) {
                tree.add_path([key.as_str()]);
            }
            let call = move || {
                let got = sonic_rs::get_many(bytes, &tree).unwrap();
                found_digest(
                    got.iter()
                        .take(MOST)
                        .map(|v| v.as_ref().map(|v| value_digest(v.as_raw_str()))),
                )
            };
            assert_eq!(call(), grippo_reads(n)(), "{name}");
            Box::new(move |_| call())
        }));
    }
}

fn main() -> ExitCode {
    instr::run_lazy("instr_find_agree", arms)
}

/// Every arm a corpus record fits. Where `mode` names an arm, only that arm is checked, because
/// each check reads the whole corpus.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let fits = |picked: bool, empty: &dyn Fn() -> bool| (mode.is_some() && !picked) || !empty();
    let mut arms = Vec::new();
    for (size, range) in [
        ("small", 3..=11),
        ("mid", 12..=18),
        ("wide", 100..=usize::MAX),
    ] {
        for (label, read, check) in [
            ("hit", Read::Hit, Check::Plain),
            ("miss", Read::Miss, Check::Plain),
            ("miss-utf8", Read::Miss, Check::Utf8),
            ("wrong", Read::Wrong, Check::Plain),
            ("wrong-closed", Read::Wrong, Check::Closed),
            ("miss-planned", Read::Miss, Check::Planned),
            ("wrong-planned", Read::Wrong, Check::Planned),
        ] {
            let name: &'static str = Box::leak(format!("{size}-{label}").into_boxed_str());
            if fits(mode == Some(name), &|| fitting(&range, read).is_empty()) {
                arms.push(arm(name, range.clone(), read, check));
            } else {
                eprintln!("{name}: no corpus record fits");
            }
        }
    }
    for size in [
        0..256,
        256..512,
        512..1024,
        1024..2048,
        2048..4096,
        4096..8192,
        8192..16384,
        16384..usize::MAX,
    ] {
        for n in [3, 5, MOST] {
            for (label, batch) in [("alone", false), ("batch", true)] {
                let name: &'static str =
                    Box::leak(format!("{}b-{label}{n}", size.start).into_boxed_str());
                if fits(mode == Some(name), &|| sized(&size).is_empty()) {
                    arms.push(many(name, size.clone(), n, batch));
                } else {
                    eprintln!("{name}: no corpus record fits");
                }
            }
        }
    }
    for size in [512..1024, 2048..4096, 8192..16384] {
        let picked =
            mode.is_some_and(|m| m.starts_with("reg") && m.ends_with(&format!("-{}b", size.start)));
        if !fits(picked, &|| sized(&size).is_empty()) {
            eprintln!("reg{}b: no corpus record fits", size.start);
            continue;
        }
        for n in SET_SIZES {
            let mut asks = vec![1, 2_usize.min(n), n];
            asks.dedup();
            for k in asks {
                for (label, eager) in [("lazy", false), ("eager", true)] {
                    let name = format!("reg{n}-k{k}-{label}-{}b", size.start);
                    arms.push(registered(name, size.clone(), n, k, eager));
                }
            }
        }
    }
    // Roots times record bytes either side of the plan's root search budget.
    for (n, size) in [
        (2, 3072..5120),
        (4, 1536..2560),
        (8, 896..1280),
        (10, 640..1024),
        (12, 512..768),
    ] {
        let name = format!("straddle{n}-k1-eager-{}b", size.start);
        if fits(mode == Some(name.as_str()), &|| sized(&size).is_empty()) {
            arms.push(registered(name, size, n, 1, true));
        } else {
            eprintln!("{name}: no corpus record fits");
        }
    }
    for n in [250, 1000, 4000] {
        arms.push(build(format!("build-{n}"), n));
    }
    for set in ["wide", "wideN", "4k"] {
        let picked = mode.is_some_and(|m| {
            m.starts_with(&format!("{set}-")) && PICKS.iter().any(|p| m.contains(p.name))
        });
        if !fits(picked, &|| wide_records(set).is_empty()) {
            eprintln!("{set}: no corpus record fits");
            continue;
        }
        for pick in PICKS {
            for reader in Reader::ALL {
                let many = matches!(reader, Reader::SonicMany);
                if !(many && (pick.below || pick.broken)) {
                    arms.push(wide_row(set, pick, reader));
                }
            }
        }
    }
    cold_arms(&mut arms);
    arms
}
