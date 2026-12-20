// Project:   grippo
// File:      crates/grippo/examples/instr_paths_small.rs
// Purpose:   A few named fields read from small JSON records: grippo's readers against sonic-rs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Named fields read from the corpus's JSON records, in three sets by field count: `json-small`
//! (3 to 11 fields, about 270 bytes), `json-mid` and `json-wide`, counting the fields the NDJSON
//! reader writes by default. A fourth, `json-escaped`, is records of any size from every JSON
//! corpus that hold a `\u` escape.
//!
//! A pick says which fields: `get4` the last four a record holds that are a string or a number,
//! `first4` and `last4` the first and last four members whatever they hold, `get1f` and `get1l`
//! the first and the last member, `get0` a key no record has. Each pick runs on:
//!
//! - `paths`: [`Paths::read_with`] then a get a field. `walk` is the read alone.
//! - `keys`: [`KeyIndex`]. `find` and `find-each`: [`Reads`] through a `Stage`.
//! - `{set}-keys-read`: [`KeyIndex::read`] over each record, and nothing asked of it.
//!   `{set}-keys-alt-memmem` is the hand prefilter it is read against: one `memmem` pass for a key
//!   that opens with `_` and one for a `\u` that could spell one.
//! - `{set}-repeated`: [`repeated_key`] over each record.
//! - `sonic`: `sonic_rs::get` a field, checked. `sonic-u` is `get_unchecked`.
//! - `many`: `sonic_rs::get_many`, checked. `many-u` is `get_many_unchecked`.
//! - `value`: `sonic_rs::Value` of the record, then a get a field.
//!
//! Three more picks go below the top level, in the set `json-deep`: records of any size from every
//! JSON corpus, up to 128 a pick, that have the shape. `nest` reads a member of a member (up to
//! three keys deep), `idx` the first element of an array up to three keys down, and `mask` the
//! first and third of three elements of such an array, with the second slot of the set unwanted so
//! the array walk skips a child that sits between two it reads. They run `sonic`, `many`, `value`
//! (a pointer into the `Value`), `paths` and `walk`.
//!
//! The sonic rows pay for the checks the grippo rows do (`get` and `get_many` validate what they
//! return, `Value` the whole record), so the unchecked rows are the floor and not the rival. The
//! sonic rows build on `x86_64` and `aarch64` only, where sonic-rs does.
//!
//! With `PATHS_DIGEST` set, `{set}-digest` prints a hash of every slot [`Paths`] gives for each
//! pick and for every JSON pointer in each record, with a missing key and a path through a scalar
//! added, so two builds can be read against each other on real records, whatever the slot is. It
//! also prints a `KEYS-DIGEST` line: a hash of every member [`KeyIndex::read`] gives for each
//! record, or the error it refuses it with.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    unsafe_code,
    reason = "sonic-rs's unchecked reads are the floor the checked rows are read against"
)]

use grippo_testkit::{corpus, json_fields};
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::json::{KeyIndex, Kind, Path, Paths, Slot, Slots, Values, Wanted, repeated_key};
use grippo::parse::{FieldBuffers, Parser};
use grippo::record::{Found, Json, Reads, Slot as ReadSlot};
use instr::{Arm, Iteration};
use memchr::memmem::Finder;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use serde::de::IgnoredAny;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use sonic_rs::{JsonValueTrait, PointerNode, PointerTree};

/// A set of records: those that hold this many fields.
#[derive(Clone)]
struct Set {
    name: &'static str,
    range: RangeInclusive<usize>,
    /// Only records that hold a `\u` escape, from every JSON-bearing corpus tag.
    escaped: bool,
}

const fn sets() -> [Set; 4] {
    [
        Set {
            name: "json-small",
            range: 3..=11,
            escaped: false,
        },
        Set {
            name: "json-mid",
            range: 12..=18,
            escaped: false,
        },
        Set {
            name: "json-wide",
            range: 100..=usize::MAX,
            escaped: false,
        },
        Set {
            name: "json-escaped",
            range: 1..=usize::MAX,
            escaped: true,
        },
    ]
}

/// Up to 64 records that are valid JSON as they stand and hold a field count in range.
fn inputs(set: &Set) -> Vec<&'static [u8]> {
    let mut all: Vec<&'static [u8]> = Vec::new();
    let tags: &[&str] = if set.escaped {
        DEEP_TAGS
    } else {
        &["json", "ndjson"]
    };
    corpus::for_each_record_of(tags, |r| {
        if all.len() >= 64 {
            return;
        }
        if field_count(r.bytes).is_some_and(|n| set.range.contains(&n))
            && (!set.escaped || r.bytes.windows(2).any(|w| w == b"\\u"))
        {
            all.push(Box::leak(r.bytes.to_vec().into_boxed_slice()));
        }
    });
    assert!(!all.is_empty(), "{}", set.name);
    all
}

/// The record's field count from its JSON, so every build picks the same records.
fn field_count(bytes: &[u8]) -> Option<usize> {
    json_fields::fields(bytes).map(|f| f.len())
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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
    let mut index = KeyIndex::new();
    let (mut hash, mut members, mut refused) = (OFFSET_BASIS, 0_usize, 0_usize);
    for input in &inputs {
        match index.read(input) {
            Ok(read) => {
                members += read.len();
                for member in read.iter() {
                    let (name, kind) = (member.name(), member.kind());
                    hash = fold(hash, name.as_bytes());
                    hash = fold(hash, format!("{kind:?}{:?}", member.span()).as_bytes());
                    hash = fold(hash, format!("{:?}", member.value_span()).as_bytes());
                }
            }
            Err(e) => {
                refused += 1;
                hash = fold(hash, format!("{e:?}").as_bytes());
            }
        }
    }
    eprintln!(
        "KEYS-DIGEST {} records={} bytes={} members={members} refused={refused} hash={hash:016x}",
        set.name,
        inputs.len(),
        inputs.iter().map(|input| input.len()).sum::<usize>()
    );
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
                Slot::MissingRoot => 1,
                Slot::MissingField(_) => 2,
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

/// A hash of every slot each deep pick reads, for two builds to compare. Printed with
/// `PATHS_DIGEST` set.
fn deep_digest(set: &Set) {
    if std::env::var_os("PATHS_DIGEST").is_none() {
        return;
    }
    let mut slots = Slots::new();
    for (pick, shape) in SHAPES {
        let prepared = prepare(&deep(set, shape), shape);
        let (mut hash, mut found) = (OFFSET_BASIS, 0_usize);
        for p in &prepared {
            let values = read(p, &mut slots);
            for &k in &p.slots {
                let slot = values.get(k).unwrap();
                found += usize::from(slot.found().is_some());
                hash = fold(hash, format!("{slot:?}").as_bytes());
            }
        }
        eprintln!(
            "PATHS-DIGEST {} {pick} records={} found={found} hash={hash:016x}",
            set.name,
            prepared.len()
        );
    }
}

/// The arms every pick of a set runs.
fn pick_arms(set: &Set, pick: &'static str, keys_of: Keys, arms: &mut Vec<Arm>) {
    let arm = |how: &str, make: fn(&[&'static [u8]], Keys) -> Iteration| {
        let name = format!("{}-{pick}-{how}", set.name);
        let set = set.clone();
        Arm::new(name, move || make(&inputs(&set), keys_of))
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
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
    }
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

/// A step of a path into a record.
#[derive(Clone)]
enum Seg {
    Key(String),
    Index(usize),
}

/// What a deep pick reads from a record.
#[derive(Clone, Copy)]
enum Shape {
    /// A member of an object member, then one more level where there is one.
    Nested,
    /// The first element of an array member.
    Indexed,
    /// Three elements of an array member, of which the first and third are wanted.
    Masked,
}

const SHAPES: [(&str, Shape); 3] = [
    ("nest", Shape::Nested),
    ("idx", Shape::Indexed),
    ("mask", Shape::Masked),
];

/// The corpus tags that hold JSON records. A line that isn't JSON in a mixed file is passed over.
const DEEP_TAGS: &[&str] = &[
    "json",
    "ndjson",
    "hec",
    "hec-batch",
    "beats",
    "otlp-logs",
    "otlp-trace",
    "otlp-metrics",
    "otlp-events",
    "mixed",
];

/// Records of every size, which the deep picks read.
const fn deep_set() -> Set {
    Set {
        name: "json-deep",
        range: 0..=usize::MAX,
        escaped: false,
    }
}

/// A record and every path a deep pick has for it, in slot order.
type Deep = Vec<(&'static [u8], Vec<Vec<Seg>>)>;

/// A key the paths here can spell without quoting.
fn plain(key: &str) -> bool {
    !key.is_empty()
        && !grippo::path::needs_quotes(key)
        && !key.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20)
}

/// The paths `shape` reads in `v`, where `v` has the shape.
fn shape_paths(v: &serde_json::Value, shape: Shape) -> Option<Vec<Vec<Seg>>> {
    let serde_json::Value::Object(map) = v else {
        return None;
    };
    match shape {
        Shape::Nested => map.iter().filter(|(k, _)| plain(k)).find_map(|(k, child)| {
            let mut path = vec![Seg::Key(k.clone())];
            let mut at = child;
            while path.len() < 3 {
                let serde_json::Value::Object(inner) = at else {
                    break;
                };
                let Some((k, next)) = inner.iter().find(|(k, _)| plain(k)) else {
                    break;
                };
                path.push(Seg::Key(k.clone()));
                at = next;
            }
            (path.len() >= 2).then(|| vec![path])
        }),
        Shape::Indexed | Shape::Masked => {
            let need = if matches!(shape, Shape::Masked) { 3 } else { 1 };
            array_in(map, need, 0)
        }
    }
}

/// The paths to the first `need` elements of the first array of that many below `map`, at most
/// three keys down.
fn array_in(
    map: &serde_json::Map<String, serde_json::Value>,
    need: usize,
    depth: usize,
) -> Option<Vec<Vec<Seg>>> {
    map.iter()
        .filter(|(k, _)| plain(k))
        .find_map(|(k, child)| match child {
            serde_json::Value::Array(items) if items.len() >= need => Some(
                (0..need)
                    .map(|i| vec![Seg::Key(k.clone()), Seg::Index(i)])
                    .collect(),
            ),
            serde_json::Value::Object(inner) if depth < 2 => {
                array_in(inner, need, depth + 1).map(|paths| {
                    paths
                        .into_iter()
                        .map(|mut path| {
                            path.insert(0, Seg::Key(k.clone()));
                            path
                        })
                        .collect()
                })
            }
            _ => None,
        })
}

/// Up to 128 records of the set that have the shape, from every JSON-bearing corpus tag.
fn deep(set: &Set, shape: Shape) -> Deep {
    let mut all: Deep = Vec::new();
    corpus::for_each_record_of(DEEP_TAGS, |r| {
        if all.len() >= 128 {
            return;
        }
        if field_count(r.bytes).is_some_and(|n| set.range.contains(&n))
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(r.bytes)
            && let Some(paths) = shape_paths(&v, shape)
        {
            all.push((Box::leak(r.bytes.to_vec().into_boxed_slice()), paths));
        }
    });
    all
}

/// The slots of a record's paths a read asks for.
fn wanted_of(shape: Shape, n: usize) -> Vec<usize> {
    if matches!(shape, Shape::Masked) {
        vec![0, 2]
    } else {
        (0..n).collect()
    }
}

fn pointer_of(path: &[Seg]) -> String {
    let mut out = String::new();
    for seg in path {
        out.push('/');
        match seg {
            Seg::Key(k) => out.push_str(&k.replace('~', "~0").replace('/', "~1")),
            Seg::Index(i) => out.push_str(&i.to_string()),
        }
    }
    out
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn nodes(path: &[Seg]) -> Vec<PointerNode> {
    path.iter()
        .map(|seg| match seg {
            Seg::Key(k) => PointerNode::from(k.as_str()),
            Seg::Index(i) => PointerNode::from(*i),
        })
        .collect()
}

/// One record with each reader's form of the paths it reads.
struct Prepared {
    input: &'static [u8],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    sonic: Vec<Vec<PointerNode>>,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    tree: PointerTree,
    paths: Paths,
    wanted: Wanted,
    slots: Vec<usize>,
    masked: bool,
}

fn prepare(data: &Deep, shape: Shape) -> Vec<Prepared> {
    data.iter()
        .map(|(input, paths)| {
            let slots = wanted_of(shape, paths.len());
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let mut tree = PointerTree::new();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let mut sonic = Vec::new();
            let mut wanted = Wanted::default();
            for &slot in &slots {
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                {
                    let steps = nodes(&paths[slot]);
                    tree.add_path(&steps);
                    sonic.push(steps);
                }
                wanted.insert(slot);
            }
            Prepared {
                input,
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                sonic,
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                tree,
                paths: Paths::new(
                    paths
                        .iter()
                        .map(|p| Path::from_pointer(&pointer_of(p)).unwrap()),
                ),
                wanted,
                slots,
                masked: matches!(shape, Shape::Masked),
            }
        })
        .collect()
}

fn read<'s>(p: &'s Prepared, scratch: &'s mut Slots) -> Values<'s, 'static> {
    if p.masked {
        p.paths.read_some_with(p.input, scratch, &p.wanted)
    } else {
        p.paths.read_with(p.input, scratch)
    }
}

/// The arms of one deep pick, which a set may have no records for.
fn deep_arms(set: &Set, pick: &'static str, shape: Shape, arms: &mut Vec<Arm>) {
    let arm = |how: &str, make: fn(Vec<Prepared>) -> Iteration| {
        let name = format!("{}-{pick}-{how}", set.name);
        let set = set.clone();
        Arm::new(name, move || {
            let prepared = prepare(&deep(&set, shape), shape);
            if prepared.is_empty() {
                return Box::new(|_: usize| 0_u64);
            }
            make(prepared)
        })
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        arms.push(arm("sonic", |prepared| {
            Box::new(move |i: usize| {
                let p = &prepared[i % prepared.len()];
                p.sonic
                    .iter()
                    .filter_map(|steps| sonic_rs::get(p.input, steps).ok())
                    .map(|v| v.as_raw_str().len() as u64)
                    .sum()
            })
        }));
        arms.push(arm("many", |prepared| {
            Box::new(move |i: usize| {
                let p = &prepared[i % prepared.len()];
                sonic_rs::get_many(p.input, &p.tree).map_or(0, |found| {
                    found
                        .iter()
                        .flatten()
                        .map(|v| v.as_raw_str().len() as u64)
                        .sum()
                })
            })
        }));
        arms.push(arm("value", |prepared| {
            Box::new(move |i: usize| {
                let p = &prepared[i % prepared.len()];
                let tree: sonic_rs::Value = sonic_rs::from_slice(p.input).unwrap();
                p.sonic
                    .iter()
                    .map(|steps| u64::from(tree.pointer(steps).is_some()))
                    .sum()
            })
        }));
    }
    arms.push(arm("paths", |prepared| {
        let mut scratch = Slots::new();
        Box::new(move |i: usize| {
            let p = &prepared[i % prepared.len()];
            let values = read(p, &mut scratch);
            p.slots
                .iter()
                .filter_map(|&k| values.get(k).and_then(Slot::found))
                .map(|raw| raw.text().len() as u64)
                .sum()
        })
    }));
    arms.push(arm("walk", |prepared| {
        let mut scratch = Slots::new();
        Box::new(move |i: usize| read(&prepared[i % prepared.len()], &mut scratch).len() as u64)
    }));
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
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        arms.push(arm("value", |set| {
            let inputs = inputs(set);
            Box::new(move |i: usize| {
                let tree: sonic_rs::Value = sonic_rs::from_slice(inputs[i % inputs.len()]).unwrap();
                u64::from(tree.is_object())
            })
        }));
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
        // What a record edit that only cares about `_` keys does by hand before it reaches for
        // `KeyIndex`: one pass for a key that opens with `_`, one for a `\u` that could spell it.
        arms.push(arm("keys-alt-memmem", |set| {
            let inputs = inputs(set);
            let (under, escape) = (Finder::new(b"\"_"), Finder::new(b"\\u"));
            Box::new(move |i: usize| {
                let json = inputs[i % inputs.len()];
                (under.find_iter(json).count() + escape.find_iter(json).count()) as u64
            })
        }));
        arms.push(arm("repeated", |set| {
            let inputs = inputs(set);
            Box::new(move |i: usize| {
                repeated_key(inputs[i % inputs.len()]).map_or(0, |r| u64::from(r.is_some()))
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
    let deep = deep_set();
    arms.push(Arm::new("json-deep-digest".to_owned(), {
        let set = deep.clone();
        move || {
            deep_digest(&set);
            Box::new(|_: usize| 0_u64)
        }
    }));
    for (pick, shape) in SHAPES {
        deep_arms(&deep, pick, shape, &mut arms);
    }
    instr::run("instr_paths_small", &arms)
}
