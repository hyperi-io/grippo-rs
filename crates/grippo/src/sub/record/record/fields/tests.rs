// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/tests.rs
// Purpose:   Tests for reading Fields as a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The fields walk and the text of its objects, against names it looks at.

use std::borrow::Cow;

use proptest::prelude::*;

use super::{
    FieldsAt, MAX_NESTING, UNDER_CALLS, first_key, locate, name_at, names, one, prefix_of, under,
    value, write_place,
};
use crate::Value;
use crate::sub::record::number::NumberReading;
use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};
use crate::sub::record::record::{Kind, Miss, Node, Record, Walk};

fn fields_of<'a>(names: impl IntoIterator<Item = String>) -> Fields<'a> {
    let mut fields = Fields::new();
    for name in names {
        fields.field(&name, FieldValue::owned(b"v".to_vec(), Hint::Text));
    }
    fields
}

fn under_calls() -> usize {
    UNDER_CALLS.with(std::cell::Cell::get)
}

/// A walk looks at each name a few times, not once per name for every key.
#[test]
fn a_walk_looks_at_each_name_a_bounded_number_of_times() {
    let n = 2_000;
    let layouts: [(&str, fn(usize) -> String); 7] = [
        ("flat", |i| format!("f{i}")),
        ("one object", |i| format!("a.f{i}")),
        ("objects in an object", |i| format!("a.b{i}.c")),
        ("one name repeated", |_| "tag".to_owned()),
        ("quoted keys", |i| format!(r#"a["k.{i}"]"#)),
        ("two spellings of the object", |i| {
            if i % 2 == 0 {
                format!("a.f{i}")
            } else {
                format!(r#"["a"].f{i}"#)
            }
        }),
        ("two spellings, objects in an object", |i| {
            if i % 2 == 0 {
                format!("a.b{i}.c")
            } else {
                format!(r#"["a"].b{i}["c"]"#)
            }
        }),
    ];
    for (layout, name) in layouts {
        let fields = fields_of((0..n).map(name));
        let record = &fields;
        let before = under_calls();
        let mut nodes = Vec::new();
        record.walk(|node| nodes.push(node)).expect("walks");
        let walked = under_calls() - before;
        assert!(
            walked <= 20 * n,
            "{layout}: {walked} looks at {n} names, {} nodes",
            nodes.len()
        );
        assert!(nodes.len() >= n, "{layout}: {} nodes", nodes.len());

        let Some(container) = nodes
            .iter()
            .find(|n| matches!(n.kind, Kind::Map | Kind::List))
        else {
            assert_eq!(layout, "flat");
            continue;
        };
        let before = under_calls();
        let text = record.text(container.at).expect("text");
        let written = under_calls() - before;
        assert!(
            written <= 20 * n,
            "{layout}: {written} looks writing {n} names"
        );
        let json: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert!(json.to_string().len() >= n, "{layout}");
    }
}

/// Mounting a list or an object reads each name a bounded number of times,
/// where each held name once read every field.
#[test]
fn mounting_looks_at_each_name_a_bounded_number_of_times() {
    let n = 2_000;
    let layouts: [(&str, fn(usize) -> String); 6] = [
        ("one object", |i| format!("a.f{i}")),
        ("objects in an object", |i| format!("a.b{i}.c")),
        ("one name repeated", |_| "tag".to_owned()),
        ("quoted keys", |i| format!(r#"a["k.{i}"]"#)),
        ("two spellings of the object", |i| {
            if i % 2 == 0 {
                format!("a.f{i}")
            } else {
                format!(r#"["a"].f{i}"#)
            }
        }),
        ("two spellings, objects in an object", |i| {
            if i % 2 == 0 {
                format!("a.b{i}.c")
            } else {
                format!(r#"["a"].b{i}["c"]"#)
            }
        }),
    ];
    for (layout, name) in layouts {
        let fields = fields_of((0..n).map(name));
        let record = &fields;
        let at = record
            .find(&[if layout == "one name repeated" {
                "tag"
            } else {
                "a"
            }])
            .expect("found");
        let before = under_calls();
        let mounted = record.mount_bytes(at);
        let looked = under_calls() - before;
        assert!(mounted.is_ok(), "{layout}: {mounted:?}");
        assert!(looked <= 20 * n, "{layout}: {looked} looks at {n} names");

        // Each object in the object replaced whole.
        let mut edits = Vec::new();
        record
            .walk(|node| {
                if node.depth == 1 && node.kind == Kind::Map {
                    edits.push((super::spot(record, node.at).unwrap(), b"m".to_vec()));
                }
            })
            .unwrap();
        let (mut fields, left) = (fields.clone(), n - edits.len());
        let replaced = edits.len();
        let before = under_calls();
        assert!(super::names_after(&fields, &edits).is_ok());
        super::write_strings(&mut fields, edits).unwrap();
        let looked = under_calls() - before;
        assert!(looked <= 20 * n, "{layout}: {looked} looks at {n} names");
        assert_eq!(
            fields.len(),
            replaced + if replaced == 0 { left } else { 0 }
        );
    }
}

/// An edit that can't be written leaves the fields as they were, whatever is
/// beside it, and the names it would leave aren't given either.
#[test]
fn a_bad_edit_leaves_every_field_as_it_was() {
    use super::{Spot, names_after, write_strings};

    let mut fields = Fields::new();
    fields.field("a", FieldValue::borrowed(b"kept", Hint::Text));
    fields.field("j", FieldValue::borrowed(br#"{"k":"kept"}"#, Hint::Json));
    let inside = |span| Spot::Inside { field: 1, span };
    for (bad, named) in [
        (Spot::One(9), false),
        (Spot::Many(9), false),
        (Spot::Object { witness: 9, len: 1 }, false),
        // Past the field, touching the edit beside it.
        (inside(11..90), true),
    ] {
        let edits = [Spot::One(0), inside(5..11), bad.clone()].map(|spot| (spot, b"m".to_vec()));
        assert_eq!(names_after(&fields, &edits).is_ok(), named, "{bad:?}");
        let wrote = write_strings(&mut fields, edits.to_vec());
        assert_eq!(wrote, Err(Miss::Malformed), "{bad:?}");
        assert_eq!(fields.bytes_at(0), Some(&b"kept"[..]), "{bad:?}");
        assert_eq!(fields.bytes_at(1), Some(&br#"{"k":"kept"}"#[..]), "{bad:?}");
    }
}

/// A prefix handle names the keys of the object in the spelling of the field
/// it points at, whichever spelling the field that opened the object has, so
/// the object reads, writes and compares the same in either order.
#[test]
fn an_object_handle_follows_the_spelling_of_its_own_field() {
    use super::Spot;

    let orders: [[&str; 3]; 2] = [
        [r#"["a"]"#, "a.b", "a.c"],
        ["a.b", r#"["a"]"#, r#"["a"].c"#],
    ];
    for names in orders {
        let fields = fields_of(names.iter().map(|n| (*n).to_owned()));
        let record = &fields;
        let mut nodes = Vec::new();
        record.walk(|node| nodes.push(node)).expect("walks");
        let maps: Vec<_> = nodes.iter().filter(|n| n.kind == Kind::Map).collect();
        assert!(!maps.is_empty(), "{names:?}: {nodes:?}");
        for node in maps {
            let text = record
                .text(node.at)
                .unwrap_or_else(|e| panic!("{names:?}: {e}"));
            assert!(
                text.starts_with('{') && text.contains(r#""b":"v""#),
                "{names:?}: {text}"
            );
            let Ok(Spot::Object { witness, len }) = super::spot(&fields, node.at) else {
                panic!("{names:?}: not an object spot");
            };
            let prefix = prefix_of(&fields, witness, len).expect("a prefix");
            assert_eq!(super::keys(prefix).collect::<Vec<_>>(), ["a"], "{names:?}");
            assert!(record.same_place(node.at, node.at));
        }
        let at = record.find(&["a"]).expect("a");
        let b = record.find_below(at, &["b"]).expect("a.b");
        assert_eq!(
            record.value(b),
            Ok(crate::sub::core::Value::from("v")),
            "{names:?}"
        );
    }
}

/// The walk as it was written before names were grouped: every key looked at
/// every field.
fn reference_walk<'a>(fields: &'a Fields<'_>) -> Result<Vec<Node<'a, FieldsAt<'a>>>, Miss> {
    let mut nodes = Vec::new();
    if names(fields).any(|name| super::keys(name).nth(MAX_NESTING + 1).is_some()) {
        return Err(Miss::Malformed);
    }
    let mut seen = vec![false; fields.len()];
    reference_members(fields, None, 0, &mut seen, &mut |n| nodes.push(n))?;
    for (i, name) in names(fields).enumerate() {
        if !seen[i] {
            one(
                fields,
                i,
                0,
                Some(Cow::Borrowed(name)),
                &mut seen,
                &mut |n| nodes.push(n),
            )?;
        }
    }
    Ok(nodes)
}

fn reference_members<'a, F: FnMut(Node<'a, FieldsAt<'a>>)>(
    fields: &'a Fields<'_>,
    prefix: Option<&'a str>,
    depth: usize,
    seen: &mut [bool],
    visit: &mut F,
) -> Result<(), Miss> {
    let mut keys: Vec<Cow<'a, str>> = Vec::new();
    for name in names(fields) {
        if let Some(rest) = under(name, prefix) {
            let (key, _) = first_key(rest);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    for key in keys {
        let node = |kind, place| Node {
            depth,
            key: Some(key.clone()),
            kind,
            at: FieldsAt(place),
            key_is_value: false,
            key_at: None,
        };
        let exact: &'a str = match locate(fields, prefix, &[&*key])? {
            super::Place::One(i) => {
                one(fields, i, depth, Some(key.clone()), seen, visit)?;
                name_at(fields, i)
            }
            super::Place::Many(first) => {
                let name = name_at(fields, first);
                visit(node(Kind::List, super::Place::Many(first)));
                for (i, n) in names(fields).enumerate() {
                    if super::same_name(n, name) {
                        one(fields, i, depth + 1, None, seen, visit)?;
                    }
                }
                name
            }
            super::Place::Object { witness, len } => {
                visit(node(Kind::Map, super::Place::Object { witness, len }));
                reference_members(
                    fields,
                    Some(prefix_of(fields, witness, len)?),
                    depth + 1,
                    seen,
                    visit,
                )?;
                continue;
            }
            super::Place::Json(..) => return Err(Miss::Malformed),
        };
        if let Some(witness) = names(fields).position(|n| under(n, Some(exact)).is_some()) {
            // The handle counts the object's keys in the witness's own spelling.
            let len = super::key_bytes(name_at(fields, witness), super::keys(exact).count())
                .ok_or(Miss::Malformed)?;
            visit(node(Kind::Map, super::Place::Object { witness, len }));
            reference_members(fields, Some(exact), depth + 1, seen, visit)?;
        }
    }
    Ok(())
}

/// The text of `place`, its lists and objects written key by key with [`locate`].
fn reference_json(
    fields: &Fields<'_>,
    place: super::Place<'_>,
    out: &mut String,
) -> Result<(), Miss> {
    match place {
        super::Place::Many(first) => {
            let name = name_at(fields, first);
            out.push('[');
            let same = (0..fields.len()).filter(|&i| super::same_name(name_at(fields, i), name));
            for (k, i) in same.enumerate() {
                if k > 0 {
                    out.push(',');
                }
                super::write_value(value(fields, i)?, 0, None, out).map_err(super::miss)?;
            }
            out.push(']');
            Ok(())
        }
        super::Place::Object { witness, len } => {
            let prefix = prefix_of(fields, witness, len)?;
            let mut keys: Vec<Cow<'_, str>> = Vec::new();
            for name in names(fields) {
                if let Some(rest) = under(name, Some(prefix)) {
                    let (key, _) = first_key(rest);
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
            out.push('{');
            for (k, key) in keys.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                super::write_string(key, out);
                out.push(':');
                reference_json(fields, locate(fields, Some(prefix), &[&**key])?, out)?;
            }
            out.push('}');
            Ok(())
        }
        place => write_place(fields, place, super::Form::Text, out).map_err(super::miss),
    }
}

/// A list or an object built around a `Hint::Json` field is JSON `serde_json`
/// reads under either reading, or `Malformed` once the field's own nesting
/// takes it past `serde_json`'s depth. The text has no such limit.
#[test]
fn a_built_container_nests_no_deeper_than_serde_json_reads() {
    for (depth, fits) in [(126, true), (127, false)] {
        let inner = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let mut fields = Fields::new();
        fields.field("n", FieldValue::borrowed(inner.as_bytes(), Hint::Json));
        fields.field("n", FieldValue::borrowed(inner.as_bytes(), Hint::Json));
        fields.field("m.b", FieldValue::borrowed(inner.as_bytes(), Hint::Json));
        let record = &fields;
        for at in [record.find(&["n"]).unwrap(), record.find(&["m"]).unwrap()] {
            assert!(record.text(at).is_ok(), "the text at depth {depth}");
            for (reading, got) in [
                (NumberReading::Cel, record.value(at)),
                (NumberReading::Exact, record.value_exact(at)),
            ] {
                match got {
                    Ok(Value::List(text) | Value::Map(text)) if fits => {
                        serde_json::from_str::<serde_json::Value>(&text).expect("JSON");
                    }
                    Err(Miss::Malformed) if !fits => {}
                    other => panic!("{reading:?} at depth {depth}: {other:?}"),
                }
            }
        }
    }
}

/// The walk of `names` and the text of each list and object in it, against
/// the walk and text a scan of every field for every key gives.
fn reads_as_a_scan_does(names: &[String]) -> Result<(), TestCaseError> {
    let fields = fields_of(names.iter().cloned());
    let record = &fields;
    let mut walked = Vec::new();
    let got = record.walk(|n| walked.push(n)).map(|()| walked);
    let want = reference_walk(&fields);
    prop_assert_eq!(&got, &want, "{:?}", names);
    for node in got.unwrap_or_default() {
        let place = node.at.0;
        let mut reference = String::new();
        if matches!(place, super::Place::Many(_) | super::Place::Object { .. })
            && reference_json(&fields, place, &mut reference).is_ok()
        {
            let text = record.text(node.at).map(Cow::into_owned);
            prop_assert_eq!(text, Ok(reference), "{:?}", names);
        }
    }
    Ok(())
}

/// A name a parser writes: each key plain where it can be and quoted where it
/// must be, or quoted whatever it holds, so two names can spell one key two ways.
fn written() -> impl Strategy<Value = String> {
    prop::collection::vec(("[a-c.\\[\\]\"]{0,3}", any::<bool>()), 1..4).prop_map(|keys| {
        let mut name = String::new();
        for (key, quoted) in keys {
            if quoted {
                name.push_str("[\"");
                name.push_str(&key.replace('"', "\\\""));
                name.push_str("\"]");
            } else {
                crate::sub::record::path::push_key(&mut name, &key);
            }
        }
        name
    })
}

/// A one-valued field and an object of the same key, spelled two ways, in
/// either order.
#[test]
fn a_field_and_an_object_of_one_key_read_as_a_scan_does() {
    for names in [[r#"["c"][""]"#, "c"], ["c", r#"["c"][""]"#]] {
        reads_as_a_scan_does(&names.map(str::to_owned)).expect("reads alike");
    }
}

/// Names whose first key is empty, spelled plain and quoted, or whose quoted
/// key is followed by a bare `[`, walk, find and write as `path::keys` reads
/// them.
#[test]
fn an_empty_or_bracketed_key_walks_finds_and_writes_as_keys_reads_it() {
    use Kind::{List, Map, Str};
    type Walked = &'static [(usize, Option<&'static str>, Kind)];
    type Found = &'static [(&'static [&'static str], &'static str)];
    let rows: [(&[&str], Walked, Found); 4] = [
        (
            &["a..x", r#"a.["x"]"#],
            &[
                (0, Some("a"), Map),
                (1, Some(""), Map),
                (2, Some("x"), Str),
                (1, Some("x"), Str),
            ],
            &[(&["a", ""], r#"{"x":"v"}"#), (&["a", "x"], "v")],
        ),
        (
            &[".", r#"[""]."#],
            &[
                (0, Some(""), Map),
                (1, Some(""), List),
                (2, None, Str),
                (2, None, Str),
            ],
            &[(&[""], r#"{"":["v","v"]}"#), (&["", ""], r#"["v","v"]"#)],
        ),
        (
            &["", r#"[""]."#],
            &[(0, Some(""), Str), (0, Some(""), Map), (1, Some(""), Str)],
            &[(&[""], "v"), (&["", ""], "v")],
        ),
        (
            &[r#"[""]["#],
            &[(0, Some(""), Map), (1, Some("["), Str)],
            &[(&[""], r#"{"[":"v"}"#), (&["", "["], "v")],
        ),
    ];
    for (names, walked, found) in rows {
        let fields = fields_of(names.iter().map(|n| (*n).to_owned()));
        let record = &fields;
        let mut nodes = Vec::new();
        record.walk(|node| nodes.push(node)).expect("walks");
        let got: Vec<_> = nodes
            .iter()
            .map(|n| (n.depth, n.key.as_deref(), n.kind))
            .collect();
        assert_eq!(got, walked, "{names:?}");
        for node in &nodes {
            if node.kind == Map {
                let text = record.text(node.at).expect("text");
                assert!(!text.contains("#text"), "{names:?}: {text}");
            }
        }
        for (path, text) in found {
            let at = record
                .find(path)
                .unwrap_or_else(|e| panic!("{names:?} {path:?}: {e}"));
            assert_eq!(record.text(at).as_deref(), Ok(*text), "{names:?} {path:?}");
        }
        let owned: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        find_all_reads_as_find_does(&owned).expect("find_all");
        reads_as_a_scan_does(&owned).expect("reads alike");
    }
}

/// A name read by its bytes against a plain first key relates to a path as
/// the key-by-key read does, the names a byte check could misread included.
#[test]
fn a_plain_first_key_read_by_bytes_relates_as_by_keys() {
    let names = [
        "a",
        "a.b",
        "a.b.c",
        "ab",
        "ab.c",
        "a[0]",
        "a[0].b",
        r#"a["x.y"]"#,
        r#"a["x.y"].b"#,
        "a.",
        "a..b",
        "a[",
        "a]",
        "b",
        "",
        ".a",
        "a.b[1]",
    ];
    let paths: [&[&str]; 4] = [&["a"], &["a", "b"], &["a", "x.y"], &["ab"]];
    for path in paths {
        assert!(!super::needs_quotes(path[0]), "{path:?}");
        for name in names {
            if name.starts_with('[') {
                continue;
            }
            assert_eq!(
                super::relate_plain(name, path[0], path),
                super::relate(name, path),
                "{name} against {path:?}"
            );
        }
    }
    assert!(super::needs_quotes("x.y") && super::needs_quotes("") && super::needs_quotes("a[0]"));
}

/// The paths a set of names reaches: each name's own keys, and every prefix
/// of them, and one key past each.
fn paths_near(names: &[String]) -> Vec<Vec<String>> {
    let mut paths: Vec<Vec<String>> = vec![vec!["z".to_owned()]];
    for name in names {
        let keys: Vec<String> = crate::sub::record::path::keys(name)
            .map(Cow::into_owned)
            .collect();
        for n in 1..=keys.len() {
            paths.push(keys[..n].to_vec());
        }
        let mut past = keys;
        past.push("z".to_owned());
        paths.push(past);
    }
    paths
}

/// `find_all` against `find`, path by path, for the paths near `names`, with no field, every other
/// field and every field holding JSON.
fn find_all_reads_as_find_does(names: &[String]) -> Result<(), TestCaseError> {
    let mut builder = crate::sub::record::record::Reads::builder();
    for path in paths_near(names) {
        builder.path(&path);
    }
    let reads = builder.build();
    for json in [|_| false, |i| i % 2 == 0, |i| i % 2 == 1, |_| true] as [fn(usize) -> bool; 4] {
        let mut fields = Fields::new();
        for (i, name) in names.iter().enumerate() {
            let value: (&[u8], Hint) = if json(i) {
                (br#"{"b":{"c":1},"k":2,"z":3}"#, Hint::Json)
            } else {
                (b"v", Hint::Text)
            };
            fields.field(name, FieldValue::borrowed(value.0, value.1));
        }
        let record = &fields;
        let mut got = vec![None; reads.len()];
        record.find_all(&reads, |i, found| {
            assert!(got[i].is_none(), "slot {i} given twice");
            got[i] = Some(found);
        });
        for (i, path) in reads.paths().enumerate() {
            prop_assert_eq!(got[i], Some(record.find(path)), "{:?} {:?}", names, path);
        }
    }
    Ok(())
}

/// `find_all` reads each path as `find` alone does where names repeat, at the
/// top and below it, so a path's group holds every field of its first key.
#[test]
fn find_all_reads_as_find_does_where_names_repeat() {
    let names = ["a", "a.b", "x", "a", "a.b", "a.c", "x", "[\"a\"].b"].map(str::to_owned);
    find_all_reads_as_find_does(&names).unwrap();
}

proptest! {
    /// A path read with the rest in one `find_all` is the path `find` reads.
    #[test]
    fn find_all_reads_each_path_as_find_does(
        names in prop::collection::vec(written(), 1..9)
    ) {
        find_all_reads_as_find_does(&names)?;
    }

    /// The same where a name is written twice, a parent holds JSON, and one
    /// key is spelled two ways.
    #[test]
    fn find_all_reads_as_find_does_among_spellings(
        names in prop::collection::vec(
            prop::sample::select(vec![
                "a", "a.b", "[\"a\"].b", "a.b.c", "j", "j.k", "[\"j\"]", "x.y", "x",
            ]).prop_map(str::to_owned),
            1..8,
        )
    ) {
        find_all_reads_as_find_does(&names)?;
    }
}

proptest! {
    /// Grouping names by their first key reads the fields as a scan of every
    /// field for every key did, whatever the spellings of a key.
    #[test]
    fn grouped_names_walk_and_write_as_a_scan_of_every_field_did(
        names in prop::collection::vec(written(), 1..9)
    ) {
        reads_as_a_scan_does(&names)?;
    }

    /// A name no parser writes, with a stray quote or bracket, walks and
    /// writes without a panic.
    #[test]
    fn a_name_no_parser_wrote_still_walks(
        names in prop::collection::vec("[a-c.\\[\\]\"]{1,6}", 1..9)
    ) {
        let fields = fields_of(names.iter().cloned());
        let record = &fields;
        let mut walked = Vec::new();
        if record.walk(|n| walked.push(n)).is_ok() {
            for node in walked {
                let _ = record.text(node.at);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// The same for a level of many fields.
    #[test]
    fn a_wide_level_reads_as_a_scan_does(
        names in prop::collection::vec("[ab]{1,2}(\\.[ab]{1,2}){0,3}", 66..110)
    ) {
        reads_as_a_scan_does(&names)?;
    }
}
