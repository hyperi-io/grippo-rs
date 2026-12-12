// Project:   grippo
// File:      crates/grippo/examples/instr_paths_small.rs
// Purpose:   A few named fields read from small JSON records: grippo's readers against sonic-rs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Named fields read from the corpus's JSON records, in three sets by field count: `json-small`
//! (3 to 11 fields, about 270 bytes), `json-mid` and `json-wide`.
//!
//! A pick says which fields: `get4` the last four a record holds that are a string or a number,
//! `first4` and `last4` the first and last four members whatever they hold, `get1f` and `get1l`
//! the first and the last member, `get0` a key no record has. Each pick runs on:
//!
//! - `paths`: [`Paths::read_with`] then a get a field. `walk` is the read alone.
//! - `keys`: [`KeyIndex`]. `find` and `find-each`: [`Reads`] through a `Stage`.
//! - `sonic`: `sonic_rs::get` a field, checked. `sonic-u` is `get_unchecked`.
//! - `many`: `sonic_rs::get_many`, checked. `many-u` is `get_many_unchecked`.
//! - `value`: `sonic_rs::Value` of the record, then a get a field.
//!
//! The sonic rows pay for the checks the grippo rows do (`get` and `get_many` validate what they
//! return, `Value` the whole record), so the unchecked rows are the floor and not the rival.
//!
//! With `PATHS_DIGEST` set, `{set}-digest` prints a hash of every slot [`Paths`] gives for each
//! pick and for every JSON pointer in each record, with a missing key and a path through a scalar
//! added, so two builds can be read against each other on real records, whatever the slot is.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    unsafe_code,
    reason = "sonic-rs's unchecked reads are the floor the checked rows are read against"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::json::{KeyIndex, Kind, Path, Paths, Slot, Slots};
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Parser};
use grippo::record::{Found, Json, Reads, Slot as ReadSlot};
use instr::{Arm, Iteration};
use serde::de::IgnoredAny;
use sonic_rs::{JsonValueTrait, PointerTree};

/// A set of records: those that hold this many fields.
#[derive(Clone)]
struct Set {
    name: &'static str,
    range: RangeInclusive<usize>,
}

const fn sets() -> [Set; 3] {
    [
        Set {
            name: "json-small",
            range: 3..=11,
        },
        Set {
            name: "json-mid",
            range: 12..=18,
        },
        Set {
            name: "json-wide",
            range: 100..=usize::MAX,
        },
    ]
}

/// Up to 64 records that parse, hold a field count in range and write as JSON.
fn inputs(set: &Set) -> Vec<&'static [u8]> {
    let ndjson = Ndjson::new();
    let mut all: Vec<&'static [u8]> = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if all.len() >= 64 {
            return;
        }
        let mut fields = FieldBuffers::new().open(r.bytes);
        let parsed = ndjson.parse(r.bytes, &mut fields);
        let mut out = String::new();
        if parsed.is_ok()
            && set.range.contains(&fields.len())
            && fields.write_json(Exact, &mut out).is_ok()
            && serde_json::from_str::<serde_json::Value>(&out).is_ok()
        {
            all.push(Box::leak(r.bytes.to_vec().into_boxed_slice()));
        }
    });
    assert!(!all.is_empty(), "{}", set.name);
    all
}

/// The top-level keys of each record in record order that a path can name as written, and
/// whether each holds a string or a number.
fn members(inputs: &[&'static [u8]]) -> Vec<Vec<(String, bool)>> {
    let mut index = KeyIndex::new();
    inputs
        .iter()
        .map(|input| {
            let Ok(read) = index.read(input) else {
                return Vec::new();
            };
            let mut names: Vec<(String, bool)> = Vec::new();
            for m in read.iter() {
                let name = m.name().into_owned();
                let plain = !name.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20);
                if plain && !names.iter().any(|(seen, _)| *seen == name) {
                    names.push((name, matches!(m.kind(), Kind::Str | Kind::Number)));
                }
            }
            names
        })
        .collect()
}

/// The last four members of each record that hold a string or a number.
fn get4(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    members(inputs)
        .into_iter()
        .map(|names| {
            let mut keys: Vec<String> = names
                .into_iter()
                .filter(|(name, scalar)| *scalar && !grippo::path::needs_quotes(name))
                .map(|(name, _)| name)
                .collect();
            let n = keys.len();
            keys.split_off(n.saturating_sub(4))
        })
        .collect()
}

fn first4(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    members(inputs)
        .into_iter()
        .map(|names| names.into_iter().take(4).map(|(name, _)| name).collect())
        .collect()
}

fn last4(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    members(inputs)
        .into_iter()
        .map(|names| {
            let n = names.len();
            names
                .into_iter()
                .skip(n.saturating_sub(4))
                .map(|(name, _)| name)
                .collect()
        })
        .collect()
}

fn get1f(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    let mut keys = first4(inputs);
    for ks in &mut keys {
        ks.truncate(1);
    }
    keys
}

fn get1l(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    let mut keys = last4(inputs);
    for ks in &mut keys {
        let n = ks.len();
        *ks = ks.split_off(n.saturating_sub(1));
    }
    keys
}

fn get0(inputs: &[&'static [u8]]) -> Vec<Vec<String>> {
    inputs
        .iter()
        .map(|_| vec!["zz_absent_key_zz".to_owned()])
        .collect()
}

type Keys = fn(&[&'static [u8]]) -> Vec<Vec<String>>;

const PICKS: [(&str, Keys); 6] = [
    ("get4", get4),
    ("last4", last4),
    ("first4", first4),
    ("get1f", get1f),
    ("get1l", get1l),
    ("get0", get0),
];

fn paths_of(keys: &[Vec<String>]) -> Vec<Paths> {
    keys.iter()
        .map(|ks| Paths::new(ks.iter().map(|k| Path::from_keys([k.as_str()]).unwrap())))
        .collect()
}

fn reads_of(keys: &[Vec<String>]) -> Vec<(Reads, Vec<ReadSlot>)> {
    keys.iter()
        .map(|ks| {
            let mut b = Reads::builder();
            let slots = ks.iter().map(|k| b.path(&[k.as_str()])).collect();
            (b.build(), slots)
        })
        .collect()
}

fn trees_of(keys: &[Vec<String>]) -> Vec<PointerTree> {
    keys.iter()
        .map(|ks| {
            let mut tree = PointerTree::new();
            for k in ks {
                tree.add_path(&[k.as_str()]);
            }
            tree
        })
        .collect()
}

/// Every JSON pointer into `v`, through objects and arrays, at most `limit` of them.
fn pointers(v: &serde_json::Value, at: &str, out: &mut Vec<String>, limit: usize) {
    let step = |segment: &str, child: &serde_json::Value, out: &mut Vec<String>| {
        if out.len() < limit {
            let pointer = format!("{at}/{}", segment.replace('~', "~0").replace('/', "~1"));
            out.push(pointer.clone());
            pointers(child, &pointer, out, limit);
        }
    };
    match v {
        serde_json::Value::Object(map) => map.iter().for_each(|(k, child)| step(k, child, out)),
        serde_json::Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, child)| step(&i.to_string(), child, out)),
        _ => {}
    }
}

/// FNV-1a over `bytes`, folded into `hash`.
fn fold(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// A hash of every slot each pick of the set reads, and of every pointer in each record with
/// two misses beside it, for two builds to compare. Printed with `PATHS_DIGEST` set.
fn digest(set: &Set) {
    if std::env::var_os("PATHS_DIGEST").is_none() {
        return;
    }
    let inputs = inputs(set);
    let mut slots = Slots::new();
    for (pick, keys_of) in PICKS {
        let keys = keys_of(&inputs);
        let (mut hash, mut found) = (OFFSET_BASIS, 0_usize);
        for (input, paths) in inputs.iter().zip(paths_of(&keys)) {
            for slot in paths.read_with(input, &mut slots).iter() {
                found += usize::from(slot.found().is_some());
                hash = fold(hash, format!("{slot:?}").as_bytes());
            }
        }
        eprintln!(
            "PATHS-DIGEST {} {pick} records={} found={found} hash={hash:016x}",
            set.name,
            inputs.len()
        );
    }
    let (mut hash, mut asked) = (OFFSET_BASIS, 0_usize);
    let mut counts = [0_usize; 5];
    for input in &inputs {
        let tree: serde_json::Value = serde_json::from_slice(input).unwrap();
        let mut wanted = Vec::new();
        pointers(&tree, "", &mut wanted, 48);
        let below: Vec<String> = wanted
            .iter()
            .take(16)
            .flat_map(|p| [format!("{p}/zz"), format!("{p}/0/zz")])
            .collect();
        wanted.extend(below);
        wanted.push("/zz_absent_key_zz/zz".to_owned());
        wanted.push(String::new());
        let paths = Paths::new(wanted.iter().map(|p| Path::from_pointer(p).unwrap()));
        for slot in paths.read_with(input, &mut slots).iter() {
            asked += 1;
            counts[match slot {
                Slot::Found(_) => 0,
                Slot::MissingKey => 1,
                Slot::MissingParent(_) => 2,
                Slot::WrongParentType(_) => 3,
                _ => 4,
            }] += 1;
            hash = fold(hash, format!("{slot:?}").as_bytes());
        }
    }
    eprintln!(
        "PATHS-DIGEST {} deep records={} slots={asked} found,key,parent,wrong,bad={counts:?} hash={hash:016x}",
        set.name,
        inputs.len()
    );
}

/// The arms every pick of a set runs.
fn pick_arms(set: &Set, pick: &'static str, keys_of: Keys, arms: &mut Vec<Arm>) {
    let arm = |how: &str, make: fn(&[&'static [u8]], Keys) -> Iteration| {
        let name = format!("{}-{pick}-{how}", set.name);
        let set = set.clone();
        Arm::new(name, move || make(&inputs(&set), keys_of))
    };
    arms.push(arm("sonic", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            keys[at]
                .iter()
                .filter_map(|k| sonic_rs::get(inputs[at], &[k.as_str()]).ok())
                .map(|v| v.as_raw_str().len() as u64)
                .sum()
        })
    }));
    arms.push(arm("sonic-u", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            keys[at]
                .iter()
                .filter_map(|k| {
                    // SAFETY: `inputs` keeps the records that parse as JSON, so they are valid
                    // JSON and valid UTF-8.
                    let found = unsafe { sonic_rs::get_unchecked(inputs[at], &[k.as_str()]) };
                    found.ok()
                })
                .map(|v| v.as_raw_str().len() as u64)
                .sum()
        })
    }));
    arms.push(arm("many", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        let trees = trees_of(&keys);
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            if keys[at].is_empty() {
                return 0;
            }
            sonic_rs::get_many(inputs[at], &trees[at]).map_or(0, |found| {
                found
                    .iter()
                    .flatten()
                    .map(|v| v.as_raw_str().len() as u64)
                    .sum()
            })
        })
    }));
    arms.push(arm("many-u", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        let trees = trees_of(&keys);
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            if keys[at].is_empty() {
                return 0;
            }
            // SAFETY: as in `sonic-u`, the records are valid JSON and valid UTF-8.
            let found = unsafe { sonic_rs::get_many_unchecked(inputs[at], &trees[at]) };
            found.map_or(0, |found| {
                found
                    .iter()
                    .flatten()
                    .map(|v| v.as_raw_str().len() as u64)
                    .sum()
            })
        })
    }));
    arms.push(arm("value", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            let tree: sonic_rs::Value = sonic_rs::from_slice(inputs[at]).unwrap();
            keys[at]
                .iter()
                .map(|k| u64::from(tree.get(k.as_str()).is_some()))
                .sum()
        })
    }));
    arms.push(arm("paths", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        let paths = paths_of(&keys);
        let mut slots = Slots::new();
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            let values = paths[at].read_with(inputs[at], &mut slots);
            (0..keys[at].len())
                .filter_map(|k| values.get(k).and_then(Slot::found))
                .map(|raw| raw.text().len() as u64)
                .sum()
        })
    }));
    arms.push(arm("walk", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        let paths = paths_of(&keys);
        let mut slots = Slots::new();
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            paths[at].read_with(inputs[at], &mut slots).len() as u64
        })
    }));
    arms.push(arm("keys", |inputs, keys_of| {
        let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
        let mut index = KeyIndex::new();
        Box::new(move |i: usize| {
            let at = i % inputs.len();
            index.read(inputs[at]).map_or(0, |members| {
                keys[at]
                    .iter()
                    .filter_map(|k| members.first(k).and_then(|m| m.value()))
                    .map(|raw| raw.text().len() as u64)
                    .sum()
            })
        })
    }));
    arms.push(arm("find", |inputs, keys_of| find(inputs, keys_of, true)));
    arms.push(arm("find-each", |inputs, keys_of| {
        find(inputs, keys_of, false)
    }));
}

/// `Reads` through a `Stage`: every slot filled at once, or each found as it is asked for.
fn find(inputs: &[&'static [u8]], keys_of: Keys, fill: bool) -> Iteration {
    let (inputs, keys) = (inputs.to_vec(), keys_of(inputs));
    let plans = reads_of(&keys);
    Box::new(move |i: usize| {
        let at = i % inputs.len();
        let (reads, slots) = &plans[at];
        let mut frame: [Found<&str>; 4] = [None; 4];
        let mut stage = reads.stage(Json::new(inputs[at]), &mut frame);
        if fill {
            stage.fill();
        }
        slots
            .iter()
            .filter_map(|s| stage.at(*s).ok())
            .map(|raw| raw.len() as u64)
            .sum()
    })
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for set in sets() {
        let arm = |how: &str, make: fn(&Set) -> Iteration| {
            let name = format!("{}-{how}", set.name);
            let set = set.clone();
            Arm::new(name, move || make(&set))
        };
        arms.push(arm("digest", |set| {
            digest(set);
            Box::new(|_: usize| 0_u64)
        }));
        arms.push(arm("value", |set| {
            let inputs = inputs(set);
            Box::new(move |i: usize| {
                let tree: sonic_rs::Value = sonic_rs::from_slice(inputs[i % inputs.len()]).unwrap();
                u64::from(tree.is_object())
            })
        }));
        arms.push(arm("skip", |set| {
            let inputs = inputs(set);
            Box::new(move |i: usize| {
                u64::from(sonic_rs::from_slice::<IgnoredAny>(inputs[i % inputs.len()]).is_ok())
            })
        }));
        arms.push(arm("keys-read", |set| {
            let inputs = inputs(set);
            let mut index = KeyIndex::new();
            Box::new(move |i: usize| {
                index
                    .read(inputs[i % inputs.len()])
                    .map_or(0, |m| m.len() as u64)
            })
        }));
        arms.push(arm("get4-parse", |set| {
            let (ndjson, inputs) = (Ndjson::new(), inputs(set));
            let keys = get4(&inputs);
            let mut spare = FieldBuffers::new();
            Box::new(move |i: usize| {
                let at = i % inputs.len();
                let mut fields = std::mem::take(&mut spare).open(inputs[at]);
                let _ = ndjson.parse(inputs[at], &mut fields);
                let mut n = 0_u64;
                for k in &keys[at] {
                    n += fields.get(k).map_or(0, |v| v.bytes.len() as u64);
                }
                spare = fields.close();
                n
            })
        }));
        for (pick, keys_of) in PICKS {
            pick_arms(&set, pick, keys_of, &mut arms);
        }
    }
    instr::run("instr_paths_small", &arms)
}
