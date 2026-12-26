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
#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use answers::Answers;
use grippo::format::ndjson::Ndjson;
use grippo::json::{KeyIndex, Path, Paths, Raw, Slot, Slots, Values, Wanted, repeated_key};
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
    inputs
        .iter()
        .map(|input| {
            let mut names: Vec<(String, bool)> = Vec::new();
            for (name, value) in json_fields::members(input).unwrap() {
                let plain = !name.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20);
                if plain && !names.iter().any(|(seen, _)| *seen == name) {
                    let scalar = value
                        .get()
                        .starts_with(['"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']);
                    names.push((name, scalar));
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
                .filter(|(name, scalar)| *scalar && plain(name))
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

/// The forms a pick arm reads `keys` with, built as the arm builds them.
fn asked(input: &'static [u8], keys: &[String]) -> Prepared {
    let one = [keys.to_vec()];
    Prepared {
        input,
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        sonic: keys
            .iter()
            .map(|k| vec![PointerNode::from(k.as_str())])
            .collect(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        tree: trees_of(&one).remove(0),
        paths: paths_of(&one).remove(0),
        wanted: Wanted::all(),
        slots: (0..keys.len()).collect(),
        masked: false,
    }
}

/// The JSON text arm kind `how` reads at each place it asks of one record.
fn answer(how: &str, p: &Prepared, keys: &[String]) -> Vec<Option<String>> {
    let raw = |v: Raw<'_>| v.text().to_owned();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let lazy = |v: &sonic_rs::LazyValue<'_>| v.as_raw_str().to_owned();
    match how {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "sonic" => (p.sonic.iter())
            .map(|steps| sonic_rs::get(p.input, steps).ok().map(|v| lazy(&v)))
            .collect(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "sonic-u" => (p.sonic.iter())
            .map(|steps| {
                // SAFETY: every record asked about parses as JSON.
                let found = unsafe { sonic_rs::get_unchecked(p.input, steps) };
                found.ok().map(|v| lazy(&v))
            })
            .collect(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "many" | "many-u" if p.sonic.is_empty() => Vec::new(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "many" | "many-u" => {
            let found = if how == "many" {
                sonic_rs::get_many(p.input, &p.tree)
            } else {
                // SAFETY: as in `sonic-u`.
                unsafe { sonic_rs::get_many_unchecked(p.input, &p.tree) }
            };
            let each = |v: &Option<sonic_rs::LazyValue<'_>>| v.as_ref().map(lazy);
            found.map_or_else(|_| Vec::new(), |all| all.iter().map(each).collect())
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "value" => {
            let tree: sonic_rs::Value = sonic_rs::from_slice(p.input).unwrap();
            let text = |v: Option<&sonic_rs::Value>| v.map(|v| sonic_rs::to_string(v).unwrap());
            if keys.is_empty() {
                p.sonic.iter().map(|s| text(tree.pointer(s))).collect()
            } else {
                keys.iter().map(|k| text(tree.get(k.as_str()))).collect()
            }
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "skip" => {
            let read = sonic_rs::from_slice::<IgnoredAny>(p.input).is_ok();
            vec![read.then(|| String::from_utf8_lossy(p.input).into_owned())]
        }
        "paths" | "walk" => {
            let mut scratch = Slots::new();
            let values = read(p, &mut scratch);
            let found = |k: &usize| values.get(*k).and_then(Slot::found).map(raw);
            p.slots.iter().map(found).collect()
        }
        "keys" => {
            let mut index = KeyIndex::new();
            let members = index.read(p.input);
            let first = |k: &String| members.as_ref().ok()?.first(k)?.value().map(raw);
            keys.iter().map(first).collect()
        }
        "keys-read" => {
            let mut index = KeyIndex::new();
            let members = index.read(p.input).ok().and_then(|read| {
                let member = read.iter().map(|m| {
                    let name = serde_json::to_string(&m.name()).unwrap();
                    Some(format!("{name}:{}", m.value()?.text()))
                });
                member.collect::<Option<Vec<_>>>()
            });
            vec![members.map(|m| format!("{{{}}}", m.join(",")))]
        }
        "find" | "find-each" => {
            let (reads, slots) = reads_of(&[keys.to_vec()]).remove(0);
            let mut frame: [Found<&str>; 4] = [None; 4];
            let mut stage = reads.stage(Json::new(p.input), &mut frame);
            if how == "find" {
                stage.fill();
            }
            let found = |s: &ReadSlot| stage.at(*s).ok().map(str::to_owned);
            slots.iter().map(found).collect()
        }
        "get4-parse" => {
            let mut fields = FieldBuffers::new().open(p.input);
            Ndjson::new().parse(p.input, &mut fields).unwrap();
            let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
            keys.iter()
                .map(|k| fields.get(k).map(|v| text(&v.bytes)))
                .collect()
        }
        _ => unreachable!("no reader for {how}"),
    }
}

/// Holds what kind `how` reads at each pointer of `at` to `serde_json`'s tree.
fn held(name: &str, how: &str, p: &Prepared, keys: &[String], at: &[String]) {
    let tree: serde_json::Value = serde_json::from_slice(p.input).unwrap();
    let got = answer(how, p, keys);
    let same = |(got, at): (&Option<String>, &String)| match (got, tree.pointer(at)) {
        // The NDJSON reader gives a string decoded, every other reader as written.
        (Some(got), Some(serde_json::Value::String(want))) if how == "get4-parse" => got == want,
        (Some(got), Some(want)) => {
            serde_json::from_str::<serde_json::Value>(got).is_ok_and(|got| got == *want)
        }
        (got, want) => got.is_none() && want.is_none(),
    };
    assert!(
        got.len() == at.len() && got.iter().zip(at).all(same),
        "{name}: reads {got:?} at {at:?}, serde_json differs on {}",
        String::from_utf8_lossy(p.input)
    );
}

fn held_pick(name: &str, how: &str, inputs: &[&'static [u8]], keys: Vec<Vec<String>>) {
    for (input, keys) in inputs.iter().zip(keys) {
        let at: Vec<String> = (keys.iter())
            .map(|k| pointer_of(&[Seg::Key(k.clone())]))
            .collect();
        held(name, how, &asked(input, &keys), &keys, &at);
    }
}

/// What [`repeated_key`] gives for each set's records.
const REPEATED: [(&str, u64); 4] = [
    ("json-small", 0xe430_d517_b175_29a5),
    ("json-mid", 0xe430_d517_b175_29a5),
    ("json-wide", 0xd902_3c04_b9c3_138e),
    ("json-escaped", 0xe430_d517_b175_29a5),
];

/// Holds a set's arm before it is counted.
fn checked(name: &str, how: &str, set: &Set, mut iteration: Iteration) -> Iteration {
    let inputs = inputs(set);
    match how {
        "get4-parse" => held_pick(name, how, &inputs, get4(&inputs)),
        // The count is the whole answer, so the counted closure gives it.
        "keys-alt-memmem" => {
            for (i, json) in inputs.iter().enumerate() {
                let want = json.windows(2).filter(|w| w == b"\"_" || w == b"\\u");
                assert_eq!(iteration(i), want.count() as u64, "{name}: record {i}");
            }
        }
        // serde_json keeps one of two members of a name, so nothing independent answers.
        "repeated" => {
            let mut answers = Answers::default();
            for input in &inputs {
                answers.add(format!("{:?}", repeated_key(input)).as_bytes());
            }
            let want = REPEATED.iter().find(|(s, _)| *s == set.name);
            answers.held(name, want.map_or(0, |&(_, figure)| figure));
        }
        _ => {
            for input in &inputs {
                let mut p = asked(input, &[]);
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                {
                    p.sonic = vec![Vec::new()];
                }
                held(name, how, &p, &[], &[String::new()]);
            }
        }
    }
    iteration
}

/// What `make` gives, once each of its first `n` answers is a new one's too, so nothing it
/// keeps carries one record's answer to the next.
fn afresh(n: usize, make: impl Fn() -> Iteration) -> Iteration {
    let mut one = make();
    for i in 0..n {
        assert_eq!(one(i), make()(i), "record {i}");
    }
    one
}

/// The arms every pick of a set runs.
fn pick_arms(set: &Set, pick: &'static str, keys_of: Keys, arms: &mut Vec<Arm>) {
    let arm = |how: &'static str, make: fn(&[&'static [u8]], Keys) -> Iteration| {
        let name = format!("{}-{pick}-{how}", set.name);
        let set = set.clone();
        Arm::new(name.clone(), move || {
            let inputs = inputs(&set);
            held_pick(&name, how, &inputs, keys_of(&inputs));
            afresh(inputs.len(), || make(&inputs, keys_of))
        })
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
        && !key
            .bytes()
            .any(|b| matches!(b, b'.' | b'[' | b']' | b'"' | b'\\') || b < 0x20)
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

/// The arms of one deep pick.
fn deep_arms(set: &Set, pick: &'static str, shape: Shape, arms: &mut Vec<Arm>) {
    let arm = |how: &'static str, make: fn(Vec<Prepared>) -> Iteration| {
        let name = format!("{}-{pick}-{how}", set.name);
        let set = set.clone();
        Arm::new(name.clone(), move || {
            let data = deep(&set, shape);
            assert!(!data.is_empty(), "{name}: no record has the shape");
            let prepared = prepare(&data, shape);
            for (p, (_, paths)) in prepared.iter().zip(&data) {
                let at: Vec<String> = p.slots.iter().map(|&k| pointer_of(&paths[k])).collect();
                held(&name, how, p, &[], &at);
            }
            afresh(data.len(), || make(prepare(&data, shape)))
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
        let arm = |how: &'static str, make: fn(&Set) -> Iteration| {
            let name = format!("{}-{how}", set.name);
            let set = set.clone();
            Arm::new(name.clone(), move || {
                checked(&name, how, &set, afresh(8, || make(&set)))
            })
        };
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
    for (pick, shape) in SHAPES {
        deep_arms(&deep, pick, shape, &mut arms);
    }
    instr::run("instr_paths_small", &arms)
}
