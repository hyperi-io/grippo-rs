// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/fields/tests.rs
// Purpose:   Tests for Fields, the parsed record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where `Fields` keeps each value, and what open, close, rollback, set,
//! rename and retain leave behind. The corpus reference in the record module holds
//! the reads to the record this one replaced.

use std::borrow::Cow;

use proptest::prelude::*;

use super::*;
use crate::sub::parser::parse::{EditSink, FieldEdits};

fn rows<'f>(fields: &'f Fields<'_>) -> Vec<(&'f str, &'f [u8], Hint)> {
    (0..fields.len())
        .filter_map(|i| Some((fields.name_at(i)?, fields.bytes_at(i)?, fields.hint_at(i)?)))
        .collect()
}

#[test]
fn a_value_is_kept_in_the_input_the_arena_or_as_a_far_borrow() {
    let input = b"host=web01 msg=hello";
    let far = vec![b'x'; 100];
    let near = b"short";
    let mut fields = FieldBuffers::new().open(input);
    fields.field("host", FieldValue::borrowed(&input[5..10], Hint::Text));
    fields.field("far", FieldValue::borrowed(&far, Hint::Text));
    fields.field("near", FieldValue::borrowed(near, Hint::Text));
    fields.field("owned", FieldValue::owned(b"made".to_vec(), Hint::Text));
    fields.field_copy("copied", b"lent for a call", Hint::Text);
    fields.field_with("built", Hint::Json, 4, &mut |arena| {
        arena.extend_from_slice(b"[1,");
        arena.extend_from_slice(b"2]");
    });
    assert_eq!(fields.span_at(0), Some(5..10));
    assert_eq!(fields.span_at(1), None);
    // With no input to lie in, an empty value lies nowhere.
    let empty: Vec<u8> = Vec::new();
    let mut none = Fields::new();
    none.field("empty", FieldValue::borrowed(&empty, Hint::Text));
    assert_eq!(none.span_at(0), None);
    assert!(std::ptr::eq(fields.bytes_at(1).unwrap(), far.as_slice()));
    assert!(std::ptr::eq(fields.bytes_at(2).unwrap(), near.as_slice()));
    let owned = fields.bytes_at(3).unwrap().as_ptr_range();
    let copied = fields.bytes_at(4).unwrap().as_ptr_range();
    let built = fields.bytes_at(5).unwrap().as_ptr();
    assert_eq!(owned.end, copied.start, "both copies sit in the one arena");
    assert_eq!(copied.end, built, "a value built in place sits beside them");
    let lent: Vec<bool> = (0..fields.len()).map(|i| fields.lent_at(i)).collect();
    assert_eq!(lent, [true, true, true, false, false, false]);
    assert_eq!(
        rows(&fields),
        [
            ("host", &b"web01"[..], Hint::Text),
            ("far", &far[..], Hint::Text),
            ("near", &near[..], Hint::Text),
            ("owned", &b"made"[..], Hint::Text),
            ("copied", &b"lent for a call"[..], Hint::Text),
            ("built", &b"[1,2]"[..], Hint::Json),
        ]
    );
}

/// A sink that only takes whole values gets a built one as an owned value.
#[test]
fn field_with_on_a_sink_that_keeps_owned_values_makes_one() {
    struct Whole(Vec<(String, FieldValue<'static>)>);
    impl FieldSink<'static> for Whole {
        fn field(&mut self, name: &str, value: FieldValue<'static>) {
            self.0.push((name.to_owned(), value));
        }
        fn push_prefix(&mut self, _: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> SinkMark {
            SinkMark(self.0.len())
        }
        fn rollback(&mut self, mark: SinkMark) {
            self.0.truncate(mark.0);
        }
    }
    let mut sink = Whole(Vec::new());
    sink.field_with("built", Hint::Text, 3, &mut |bytes| {
        bytes.extend_from_slice(b"abc");
    });
    sink.field_with("empty", Hint::Text, 0, &mut |_| {});
    assert_eq!(sink.0[0].0, "built");
    assert!(matches!(&sink.0[0].1.bytes, Cow::Owned(b) if b == b"abc"));
    assert!(matches!(&sink.0[1].1.bytes, Cow::Owned(b) if b.is_empty()));
}

#[test]
fn a_prefix_joins_the_name_and_drops_the_dot_before_a_quoted_key() {
    let mut fields = Fields::new();
    fields.push_prefix("labels.");
    fields.field(r#"["app.kind"]"#, FieldValue::borrowed(b"web", Hint::Text));
    fields.field("plain", FieldValue::borrowed(b"x", Hint::Text));
    fields.pop_prefix();
    fields.field("after", FieldValue::borrowed(b"y", Hint::Text));
    let names: Vec<&str> = fields.iter().map(|(n, _)| n).collect();
    assert_eq!(names, [r#"labels["app.kind"]"#, "labels.plain", "after"]);
}

#[test]
fn a_number_is_its_text_and_the_number_beside_it() {
    let mut fields = Fields::new();
    fields.number("i", Number::Int(-7));
    fields.field("t", FieldValue::borrowed(b"7", Hint::Int));
    fields.number("f", Number::Float(1.0));
    fields.number("u", Number::UInt(u64::MAX));
    assert_eq!(
        rows(&fields),
        [
            ("i", &b"-7"[..], Hint::Int),
            ("t", &b"7"[..], Hint::Int),
            ("f", &b"1.0"[..], Hint::Float),
            ("u", &b"18446744073709551615"[..], Hint::Int),
        ]
    );
    let numbers: Vec<Option<Number>> = (0..4).map(|i| fields.number_at(i)).collect();
    assert_eq!(
        numbers,
        [
            Some(Number::Int(-7)),
            None,
            Some(Number::Float(1.0)),
            Some(Number::UInt(u64::MAX))
        ]
    );
    fields.set(0, b"masked", Hint::Text);
    assert_eq!(fields.number_at(0), None, "a set value is text");
    assert_eq!(fields.number_at(2), Some(Number::Float(1.0)));
}

/// A rollback to every mark, with values in every home and a set value past
/// later ones in the arena, keeps every byte a kept field reads.
#[test]
fn a_rollback_cuts_back_to_the_mark_and_no_further() {
    let input = b"a=1 b=22 c=333";
    let far = vec![b'f'; 67];
    let build = || {
        let mut f = FieldBuffers::new().open(input);
        f.field("a", FieldValue::borrowed(&input[2..3], Hint::Int));
        f.field("far", FieldValue::borrowed(&far, Hint::Text));
        f.field(
            "arena",
            FieldValue::owned(b"rewritten".to_vec(), Hint::Text),
        );
        f.number("n", Number::Int(42));
        f.field("far2", FieldValue::borrowed(&far[1..], Hint::Text));
        f.field("c", FieldValue::borrowed(&input[11..14], Hint::Int));
        f
    };
    let full = build();
    for keep in 0..=full.len() {
        for set_first in [false, true] {
            let mut f = build();
            if set_first {
                f.set(0, b"set past the rest", Hint::Text);
            }
            let before: Vec<(String, Vec<u8>, Hint)> = rows(&f)[..keep]
                .iter()
                .map(|&(n, b, h)| (n.to_owned(), b.to_vec(), h))
                .collect();
            let mark = SinkMark(keep);
            f.rollback(mark);
            assert_eq!(f.mark(), mark);
            f.field("z", FieldValue::owned(b"after".to_vec(), Hint::Text));
            f.number("y", Number::Int(9));
            let after: Vec<(String, Vec<u8>, Hint)> = rows(&f)
                .iter()
                .map(|&(n, b, h)| (n.to_owned(), b.to_vec(), h))
                .collect();
            assert_eq!(&after[..keep], &before[..], "keep {keep}, set {set_first}");
            assert_eq!(after.len(), keep + 2);
            assert_eq!(f.number_at(keep + 1), Some(Number::Int(9)));
            let natives = (0..keep).filter(|&i| f.number_at(i).is_some()).count();
            assert_eq!(natives, usize::from(keep > 3), "keep {keep}");
        }
    }
}

/// A rollback drops the names its repeat marks copied, so a sink a budget
/// keeps rolling back doesn't grow them.
#[test]
fn a_rollback_drops_the_names_its_repeats_copied() {
    let copied = |f: &Fields<'_>| f.b.repeats.as_ref().map_or(0, |r| r.names.len());
    let mut from = Fields::new();
    from.push_prefix("a");
    from.repeat();
    from.pop_prefix();
    from.field("a.x", FieldValue::owned(b"1".to_vec(), Hint::Text));
    // The second record is a one-step copy, holding the first's marks as they stand.
    let mut copy = Fields::new();
    from.write_to(&mut copy);
    assert_eq!((copied(&copy), copy.len()), (1, 1));
    for mut f in [from, copy] {
        let mark = f.mark();
        for _ in 0..100 {
            f.push_prefix("long.name");
            f.repeat();
            f.pop_prefix();
            f.field("long.name.y", FieldValue::owned(b"2".to_vec(), Hint::Text));
            f.rollback(mark);
            assert_eq!(copied(&f), 1);
        }
        f.rollback(SinkMark(0));
        assert_eq!(copied(&f), 0);
    }
}

#[test]
fn a_rename_moves_the_names_after_it() {
    let cases: &[(&[(usize, &str)], [&str; 3])] = &[
        (
            &[(1, "a much longer name"), (0, ""), (9, "past the end")],
            ["", "a much longer name", "ccc"],
        ),
        (&[(2, "c")], ["a", "bb", "c"]),
        (&[(2, "")], ["a", "bb", ""]),
        (&[(1, ""), (2, "")], ["a", "", ""]),
        (&[(2, "longer than ccc")], ["a", "bb", "longer than ccc"]),
    ];
    for (renames, want) in cases {
        let mut fields = Fields::new();
        for name in ["a", "bb", "ccc"] {
            fields.field(name, FieldValue::borrowed(b"v", Hint::Text));
        }
        for &(i, name) in *renames {
            fields.rename(i, name);
        }
        let names: Vec<&str> = fields.iter().map(|(n, _)| n).collect();
        assert_eq!(names, want, "{renames:?}");
        fields.field("d", FieldValue::borrowed(b"v", Hint::Text));
        assert_eq!(fields.name_at(3), Some("d"), "{renames:?}");
    }
}

#[test]
fn retain_keeps_names_values_and_numbers_in_step() {
    let input = b"0123456789";
    let mut fields = FieldBuffers::new().open(input);
    fields.field("drop.a", FieldValue::borrowed(&input[0..2], Hint::Text));
    fields.number("keep.n", Number::Int(5));
    fields.number("drop.n", Number::Int(6));
    fields.field("keep.s", FieldValue::borrowed(&input[4..9], Hint::Text));
    fields.number("keep.m", Number::Float(2.5));
    fields.retain(|name, _| name.starts_with("keep."));
    assert_eq!(
        rows(&fields),
        [
            ("keep.n", &b"5"[..], Hint::Int),
            ("keep.s", &b"45678"[..], Hint::Text),
            ("keep.m", &b"2.5"[..], Hint::Float),
        ]
    );
    let numbers: Vec<Option<Number>> = (0..3).map(|i| fields.number_at(i)).collect();
    assert_eq!(
        numbers,
        [Some(Number::Int(5)), None, Some(Number::Float(2.5))]
    );
    assert_eq!(fields.span_at(1), Some(4..9));
}

/// Buffers moved from record to record keep their room, and a record opened
/// on them holds nothing of the one before.
#[test]
fn closed_buffers_open_empty_with_their_room_kept() {
    let mut buffers = FieldBuffers::new();
    let far = vec![b'z'; 128];
    let mut room = None;
    for round in 0..4 {
        let line = format!("k{round}=v{round}");
        let mut fields = buffers.open(line.as_bytes());
        assert!(fields.is_empty(), "round {round}");
        fields.push_prefix("p.");
        fields.field("k", FieldValue::borrowed(&line.as_bytes()[3..], Hint::Text));
        fields.field("far", FieldValue::borrowed(&far, Hint::Text));
        fields.field("own", FieldValue::owned(vec![b'o'; 300], Hint::Text));
        fields.number("n", Number::Int(round));
        assert_eq!(fields.name_at(0), Some("p.k"));
        assert_eq!(fields.bytes_at(0), Some(format!("v{round}").as_bytes()));
        buffers = fields.close();
        let now = (
            buffers.names.capacity(),
            buffers.arena.capacity(),
            buffers.values.capacity(),
            buffers.far.capacity(),
        );
        assert!(now.3 > 0, "the far list's room comes back");
        if let Some(before) = room {
            assert_eq!(now, before, "round {round} grew no buffer");
        }
        room = Some(now);
        assert!(buffers.names.is_empty() && buffers.prefixes.current().is_empty());
    }
}

#[test]
fn text_over_a_str_input_slices_it_and_any_other_is_checked() {
    let input = "naïve=über";
    let other = String::from(input);
    let opened: [(&str, fn(&str) -> Fields<'_>); 3] = [
        ("open_str", |s| FieldBuffers::new().open_str(s)),
        ("input_text", |s| {
            let mut fields = FieldBuffers::new().open(s.as_bytes());
            fields.input_text(s);
            fields
        }),
        ("bytes", |s| FieldBuffers::new().open(s.as_bytes())),
    ];
    for (how, open) in opened {
        let mut fields = open(input);
        fields.input_text(&other);
        fields.field(
            "a",
            FieldValue::borrowed(&input.as_bytes()[7..], Hint::Text),
        );
        // A span that cuts a character in two isn't text.
        fields.field(
            "cut",
            FieldValue::borrowed(&input.as_bytes()[2..3], Hint::Text),
        );
        fields.field("bad", FieldValue::borrowed(b"\xff", Hint::Text));
        assert_eq!(fields.text_at(0), Some(Ok("über")), "{how}");
        assert!(matches!(fields.text_at(1), Some(Err(_))), "{how}");
        assert!(matches!(fields.text_at(2), Some(Err(_))), "{how}");
        assert_eq!(fields.text_at(3), None, "{how}");
        // Text of another input is never kept as this one's.
        assert_eq!(fields.text.is_some(), how != "bytes", "{how}");
    }
}

#[test]
fn into_owned_copies_every_borrow_and_reads_the_same() {
    let input = b"one two";
    let far = vec![b'f'; 64];
    let mut fields = FieldBuffers::new().open(input);
    fields.field("a", FieldValue::borrowed(&input[..3], Hint::Text));
    fields.field("b", FieldValue::borrowed(&far, Hint::Json));
    fields.number("n", Number::Int(1));
    let want: Vec<(String, Vec<u8>, Hint)> = rows(&fields)
        .iter()
        .map(|&(n, b, h)| (n.to_owned(), b.to_vec(), h))
        .collect();
    let owned: Fields<'static> = fields.clone().into_owned();
    drop(far);
    let got: Vec<(String, Vec<u8>, Hint)> = rows(&owned)
        .iter()
        .map(|&(n, b, h)| (n.to_owned(), b.to_vec(), h))
        .collect();
    assert_eq!(got, want);
    assert_eq!(owned.span_at(0), None);
    assert_eq!(owned.number_at(2), Some(Number::Int(1)));
    assert!(owned.lent_at(0));
}

/// A record written into another sink gives it what the first held: input
/// spans lent, a number as a number, the rest copied.
#[test]
fn write_to_hands_each_field_on_as_it_was_kept() {
    let input = b"lent";
    let mut fields = FieldBuffers::new().open(input);
    fields.field("a", FieldValue::borrowed(input, Hint::Text));
    fields.field("b", FieldValue::owned(b"made".to_vec(), Hint::Text));
    fields.number("n", Number::Float(0.5));
    let mut out = FieldBuffers::new().open(input);
    out.push_prefix("p.");
    fields.write_to(&mut out);
    assert_eq!(
        rows(&out),
        [
            ("p.a", &b"lent"[..], Hint::Text),
            ("p.b", &b"made"[..], Hint::Text),
            ("p.n", &b"0.5"[..], Hint::Float),
        ]
    );
    assert_eq!(out.span_at(0), Some(0..4));
    assert_eq!(out.number_at(2), Some(Number::Float(0.5)));
    assert!(!out.lent_at(1));
}

/// A record holding each kind of value and two elements of `r.a`, the first
/// field renamed out of its element when `renamed`.
fn source<'a>(input: &'a [u8], far: &'a [u8], renamed: bool) -> Fields<'a> {
    let mut fields = FieldBuffers::new().open(input);
    fields.push_prefix("r.a");
    fields.repeat_filled();
    fields.pop_prefix();
    fields.field("r.a.x", FieldValue::borrowed(&input[0..4], Hint::Text));
    fields.field("r.a.y", FieldValue::borrowed(far, Hint::Text));
    fields.number("r.n", Number::Float(0.5));
    fields.field("r.m", FieldValue::owned(b"made".to_vec(), Hint::Text));
    fields.field_copy("r.c", b"copied", Hint::Text);
    fields.push_prefix("r.a");
    fields.repeat_filled();
    fields.pop_prefix();
    fields.field("r.a.x", FieldValue::borrowed(&input[4..8], Hint::Text));
    if renamed {
        fields.rename(0, "q");
    }
    fields
}

/// Which marks start an element, with where, for the record's repeats that
/// hold a field.
fn held(fields: &Fields<'_>) -> Vec<(usize, String)> {
    fields
        .repeat_starts()
        .into_iter()
        .filter(|&(.., held)| held)
        .map(|(at, name, _)| (at, name.to_owned()))
        .collect()
}

/// A destination of each kind, and whether a record is copied into it in one
/// step. Any other takes it field by field.
fn destination<'a>(kind: &str, input: &'a [u8]) -> (Fields<'a>, bool) {
    let mut out = Fields::new();
    let one_step = match kind {
        "new" | "recycled" => true,
        "cleared" => {
            out.field_copy("x", b"1", Hint::Text);
            out.clear();
            true
        }
        "holding a field" => {
            out.field_copy("x", b"1", Hint::Text);
            false
        }
        "under a prefix" => {
            out.push_prefix("p.");
            false
        }
        "over an input" => {
            out = FieldBuffers::new().open(input);
            false
        }
        other => panic!("{other}"),
    };
    if kind == "recycled" {
        let mut spent = Fields::new();
        spent.field_copy("x", b"1", Hint::Text);
        out = FieldBuffers::open(spent.close(), &[]);
    }
    (out, one_step)
}

/// A record copied in one step reads as the same record copied by field,
/// whatever the destination holds, and the destinations that can't take it in
/// one step take it by field.
#[test]
fn write_to_copies_in_one_step_only_into_a_destination_that_holds_nothing() {
    let (input, far) = (b"lent in a record".as_slice(), b"far borrow".as_slice());
    for renamed in [false, true] {
        for kind in [
            "new",
            "recycled",
            "cleared",
            "holding a field",
            "under a prefix",
            "over an input",
        ] {
            let src = source(input, far, renamed);
            let (mut whole, one_step) = destination(kind, input);
            let mut by_field = FieldByField(destination(kind, input).0);
            assert_eq!(
                destination(kind, input).0.copy_record(&src),
                one_step,
                "{kind}"
            );
            src.write_to(&mut whole);
            src.write_to(&mut by_field);
            let by_field = by_field.0;
            let what = format!("{kind}, renamed {renamed}");
            assert_eq!(rows(&whole), rows(&by_field), "{what}");
            for i in 0..whole.len() {
                assert_eq!(whole.lent_at(i), by_field.lent_at(i), "{what} {i}");
                assert_eq!(whole.span_at(i), by_field.span_at(i), "{what} {i}");
                assert_eq!(whole.number_at(i), by_field.number_at(i), "{what} {i}");
            }
            assert_eq!(held(&whole), held(&by_field), "{what}");
            let (mut whole, mut by_field) = (
                destination(kind, input).0,
                FieldByField(destination(kind, input).0),
            );
            let (at_whole, at_field) = (whole.mark(), by_field.mark());
            src.write_to(&mut whole);
            src.write_to(&mut by_field);
            whole.rollback(at_whole);
            by_field.rollback(at_field);
            assert_eq!(rows(&whole), rows(&by_field.0), "rolled back, {what}");
            assert_eq!(whole.b.arena.len(), by_field.0.b.arena.len(), "{what}");
        }
    }
}

/// A repeat with no field in its element is left out of a copy, so the next
/// field of its name written there starts no element, copied in one step or not.
#[test]
fn a_copy_leaves_out_a_repeat_that_holds_no_field() {
    for (before, after) in [("", "other"), ("items.x", ""), ("items.x", "other")] {
        let mut src = Fields::new();
        for name in [before, "", after] {
            if name.is_empty() {
                src.push_prefix("items");
                src.repeat();
                src.pop_prefix();
            } else {
                src.field_copy(name, b"1", Hint::Text);
            }
        }
        let (mut whole, mut by_field) = (Fields::new(), FieldByField(Fields::new()));
        src.write_to(&mut whole);
        src.write_to(&mut by_field);
        for out in [&mut whole, &mut by_field.0] {
            let mark = out.mark();
            out.field_copy("items.x", b"2", Hint::Text);
            assert_eq!(held(out), [], "{before:?}, {after:?}");
            // A repeat written since does start one, in the copy and in its own copy.
            out.rollback(mark);
            out.push_prefix("items");
            out.repeat();
            out.pop_prefix();
            out.field_copy("items.x", b"2", Hint::Text);
            let mut again = Fields::new();
            out.write_to(&mut again);
            again.field_copy("items.x", b"3", Hint::Text);
            let start = vec![(out.len() - 1, "items".to_owned())];
            assert_eq!((held(out), held(&again)), (start.clone(), start));
        }
    }
}

/// A rollback keeps the repeats written before its mark and drops the ones
/// after, though both stand at one field.
#[test]
fn a_rollback_tells_a_repeat_before_its_mark_from_one_after() {
    let repeat = |fields: &mut Fields<'_>, name: &str| {
        fields.push_prefix(name);
        fields.repeat();
        fields.pop_prefix();
    };
    for (before, after) in [(true, true), (true, false), (false, true), (false, false)] {
        for tried in [false, true] {
            let mut fields = Fields::new();
            fields.field_copy("a.x", b"1", Hint::Text);
            if before {
                repeat(&mut fields, "a");
            }
            let mark = fields.mark();
            if after {
                repeat(&mut fields, "a.b");
            }
            if tried {
                fields.field_copy("a.b.tmp", b"drop", Hint::Text);
            }
            fields.rollback(mark);
            assert_eq!(fields.mark(), mark);
            fields.field_copy("a.b.y", b"2", Hint::Text);
            let want: &[(usize, String)] = &[(1, "a".to_owned())];
            assert_eq!(
                held(&fields),
                &want[..usize::from(before)],
                "{before}, {after}, {tried}"
            );
        }
    }
}

/// A repeat above the ones before a mark leaves them for the rollback, so it
/// drops the fields under the later one and a field after it reads as before.
#[test]
fn a_rollback_past_a_repeat_above_earlier_ones_keeps_them() {
    let repeat = |fields: &mut Fields<'_>, name: &str| {
        fields.push_prefix(name);
        fields.repeat();
        fields.pop_prefix();
    };
    let mut fields = Fields::new();
    repeat(&mut fields, "a.b");
    repeat(&mut fields, "a.c");
    let mark = fields.mark();
    repeat(&mut fields, "a");
    fields.field_copy("a.x", b"1", Hint::Text);
    fields.field_copy("a.y", b"2", Hint::Text);
    assert_eq!(held(&fields), [(0, "a".to_owned())]);
    fields.rollback(mark);
    assert_eq!((fields.len(), fields.mark()), (0, mark));
    fields.field_copy("a.c.x", b"3", Hint::Text);
    assert_eq!(held(&fields), [(0, "a.c".to_owned())]);
}

/// A failed parse rolls back what it wrote, in work that doesn't grow with the
/// repeats the record holds.
#[test]
fn a_rollback_costs_what_it_drops() {
    let work = |n: usize| {
        let mut fields = Fields::new();
        let write = |fields: &mut Fields<'_>, count: usize| {
            for _ in 0..count {
                fields.push_scope("a", Scope::Filled);
                fields.field_copy("x", b"1", Hint::Text);
                fields.pop_scope();
            }
        };
        write(&mut fields, n);
        grippo_testkit::instructions::user_instructions(|| {
            for _ in 0..n {
                let mark = fields.mark();
                write(&mut fields, 2);
                fields.rollback(mark);
            }
        })
    };
    match (work(1_000), work(8_000)) {
        (Ok(short), Ok(long)) => assert!(
            long < 12 * short,
            "{short} instructions, {long} at 8 times the size"
        ),
        (Err(why), _) | (_, Err(why)) => {
            grippo_testkit::instructions::not_counted("a rollback's cost", &why);
        }
    }
}

/// A record whose arena holds bytes no field reads is copied by field, which
/// leaves them out.
#[test]
fn a_source_with_dead_bytes_is_copied_by_field() {
    let (input, far) = (b"lent in a record".as_slice(), b"far borrow".as_slice());
    let mut src = source(input, far, false);
    src.set(3, b"a value longer than the one it replaced", Hint::Text);
    assert!(src.b.dead > 0);
    let mut out = Fields::new();
    assert!(!out.copy_record(&src));
    src.write_to(&mut out);
    assert_eq!(rows(&out), rows(&src));
    assert_eq!(out.b.dead, 0);
}

#[test]
fn get_and_get_all_read_by_full_name_and_equality_ignores_where_bytes_are() {
    let input = b"x y";
    let mut a = FieldBuffers::new().open(input);
    let mut b = Fields::new();
    for f in [&mut a, &mut b] {
        f.field("t", FieldValue::borrowed(&input[..1], Hint::Text));
        f.field("t", FieldValue::borrowed(&input[2..], Hint::Text));
    }
    assert_eq!(a, b);
    assert_eq!(a.get("t").map(|v| v.bytes), Some(Cow::Borrowed(&b"x"[..])));
    let all: Vec<Vec<u8>> = a.get_all("t").map(|v| v.bytes.into_owned()).collect();
    assert_eq!(all, [b"x".to_vec(), b"y".to_vec()]);
    assert!(a.get("u").is_none());
    b.set(1, b"z", Hint::Text);
    assert_ne!(a, b);
    assert_eq!(format!("{b:?}").matches("\"t\"").count(), 2);
}

fn name_work() -> usize {
    NAME_WORK.with(std::cell::Cell::get)
}

#[test]
fn rename_each_renames_in_one_pass_and_a_same_length_name_in_place() {
    let mut fields = Fields::new();
    for name in ["a", "bb", "ccc", "dddd"] {
        fields.field(name, FieldValue::borrowed(b"v", Hint::Text));
    }
    let before = name_work();
    fields.rename_each(|i, name| (i % 2 == 1).then(|| name.to_uppercase()));
    assert_eq!(
        name_work() - before,
        6,
        "only the two new names are written"
    );
    fields.rename_each(|i, _| match i {
        0 => Some("a much longer name"),
        2 => Some(""),
        _ => None,
    });
    let names: Vec<&str> = fields.names().collect();
    assert_eq!(names, ["a much longer name", "BB", "", "DDDD"]);
    fields.field("e", FieldValue::borrowed(b"v", Hint::Text));
    assert_eq!(fields.name_at(4), Some("e"));
}

/// Renaming a tenth of the fields does about ten times the work for ten times
/// the fields, where renaming them one at a time does about a hundred.
#[test]
fn renaming_many_fields_grows_linearly() {
    let wide = |n: usize| {
        let mut fields = Fields::new();
        for i in 0..n {
            fields.field(
                &format!("field{i:05}"),
                FieldValue::borrowed(b"v", Hint::Text),
            );
        }
        fields
    };
    let bulk = |n: usize| {
        let mut fields = wide(n);
        let before = name_work();
        fields.rename_each(|i, _| i.is_multiple_of(10).then(|| format!("renamed.{i}")));
        assert_eq!(fields.name_at(10), Some("renamed.10"));
        name_work() - before
    };
    let (small, mid, big) = (bulk(100), bulk(1_000), bulk(10_000));
    assert!(mid <= small * 12 && big <= mid * 12, "{small} {mid} {big}");
    let one_at_a_time = |n: usize| {
        let mut fields = wide(n);
        let before = name_work();
        for i in (0..n).step_by(10) {
            fields.rename(i, &format!("renamed.{i}"));
        }
        name_work() - before
    };
    let (small, mid) = (one_at_a_time(100), one_at_a_time(1_000));
    assert!(
        mid > small * 50,
        "the measure sees quadratic work: {small} {mid}"
    );
}

static INPUT: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
static FAR: &[u8] = b"far borrow bytes kept as they are, outside of the input buffer ..";

#[derive(Debug, Clone)]
enum Op {
    Input(usize, usize),
    Far(usize),
    Owned(usize),
    Built(usize),
    Number(i64),
    Set(usize, usize),
    Retain(u64),
    Rename(usize, usize),
    Mark,
    Rollback,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..48usize, 0..16usize).prop_map(|(s, l)| Op::Input(s, l)),
        2 => (0..64usize).prop_map(Op::Far),
        2 => (0..40usize).prop_map(Op::Owned),
        2 => (0..40usize).prop_map(Op::Built),
        1 => any::<i64>().prop_map(Op::Number),
        3 => (any::<usize>(), 0..40usize).prop_map(|(i, l)| Op::Set(i, l)),
        1 => any::<u64>().prop_map(Op::Retain),
        1 => (0..3usize, 0..6usize).prop_map(|(s, l)| Op::Rename(s, l)),
        2 => Just(Op::Mark),
        2 => Just(Op::Rollback),
    ]
}

/// The arena bytes and far entries the fields read, by a scan.
fn live(fields: &Fields<'_>) -> (usize, usize) {
    let arena = fields
        .b
        .values
        .iter()
        .filter(|v| v.home & WHERE == IN_ARENA);
    let far = fields.b.values.iter().filter(|v| v.home & WHERE == IN_FAR);
    (arena.map(|v| v.len).sum(), far.count())
}

fn apply(
    fields: &mut Fields<'static>,
    model: &mut Vec<(String, Vec<u8>)>,
    marks: &mut Vec<usize>,
    op: &Op,
    n: usize,
) {
    let name = format!("f{n}");
    match *op {
        Op::Input(s, l) => {
            fields.field(&name, FieldValue::borrowed(&INPUT[s..s + l], Hint::Text));
            model.push((name, INPUT[s..s + l].to_vec()));
        }
        Op::Far(l) => {
            fields.field(&name, FieldValue::borrowed(&FAR[..l], Hint::Text));
            model.push((name, FAR[..l].to_vec()));
        }
        Op::Owned(l) => {
            fields.field(&name, FieldValue::owned(vec![b'o'; l], Hint::Text));
            model.push((name, vec![b'o'; l]));
        }
        Op::Built(l) => {
            fields.field_with(&name, Hint::Text, l, &mut |arena| {
                arena.resize(arena.len() + l, b'b');
            });
            model.push((name, vec![b'b'; l]));
        }
        Op::Number(x) => {
            fields.number(&name, Number::Int(x));
            model.push((name, x.to_string().into_bytes()));
        }
        Op::Set(i, l) if !model.is_empty() => {
            let i = i % model.len();
            fields.set(i, &vec![b's'; l], Hint::Text);
            model[i].1 = vec![b's'; l];
        }
        Op::Set(..) => {}
        Op::Retain(mask) => {
            let mut i = 0;
            fields.retain(|_, _| {
                i += 1;
                (mask >> ((i - 1) % 64)) & 1 == 1
            });
            let mut i = 0;
            model.retain(|_| {
                i += 1;
                (mask >> ((i - 1) % 64)) & 1 == 1
            });
        }
        Op::Rename(stride, l) => {
            let new = |i: usize| {
                i.is_multiple_of(stride + 1)
                    .then(|| format!("r{}{i}", "x".repeat(l)))
            };
            fields.rename_each(|i, _| new(i));
            for (i, (name, _)) in model.iter_mut().enumerate() {
                if let Some(new) = new(i) {
                    *name = new;
                }
            }
        }
        Op::Mark => marks.push(model.len()),
        Op::Rollback => {
            if let Some(mark) = marks.pop() {
                fields.rollback(SinkMark(mark));
                model.truncate(mark);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000))]

    /// Any run of writes, sets, renames, retains and rollbacks reads as a plain
    /// list of names and bytes would, and holds no more than twice the bytes
    /// its fields read, plus the slack a record keeps.
    #[test]
    fn storage_stays_bounded_by_what_the_fields_read(ops in prop::collection::vec(op(), 1..200)) {
        let mut fields = FieldBuffers::new().open(INPUT);
        let (mut model, mut marks) = (Vec::new(), Vec::new());
        for (n, op) in ops.iter().enumerate() {
            apply(&mut fields, &mut model, &mut marks, op, n);
            let got: Vec<(String, Vec<u8>)> = fields
                .iter()
                .map(|(name, value)| (name.to_owned(), value.bytes.into_owned()))
                .collect();
            prop_assert_eq!(&got, &model, "after {:?}", op);
            let (arena, far) = live(&fields);
            prop_assert_eq!(fields.b.arena.len() - fields.b.dead, arena, "after {:?}", op);
            prop_assert_eq!(fields.far.len() - fields.b.dead_far, far, "after {:?}", op);
            let held = fields.b.arena.len() + fields.far.len() * FAR_BYTES;
            let live = arena + far * FAR_BYTES;
            let slack = DEAD_FLOOR + DEAD_A_FIELD * fields.len();
            prop_assert!(held <= 2 * live + slack, "{} held, {} live, after {:?}", held, live, op);
        }
    }
}

/// A set and a rollback over and over, or a write and a retain, holds the
/// arena to what the fields read.
#[test]
fn repeated_sets_rollbacks_and_retains_reclaim_their_bytes() {
    let mut fields = FieldBuffers::new().open(INPUT);
    fields.field("kept", FieldValue::owned(vec![b'k'; 32], Hint::Text));
    for _ in 0..10_000 {
        let mark = fields.mark();
        fields.field("tried", FieldValue::owned(vec![b't'; 64], Hint::Text));
        fields.set(1, &[b's'; 64], Hint::Text);
        fields.set(0, &[b'k'; 32], Hint::Text);
        fields.rollback(mark);
        fields.field("gone", FieldValue::borrowed(&FAR[..8], Hint::Text));
        fields.retain(|name, _| name != "gone");
    }
    assert_eq!(rows(&fields), [("kept", &[b'k'; 32][..], Hint::Text)]);
    let held = fields.b.arena.len() + fields.far.len() * FAR_BYTES;
    assert!(
        held <= 2 * 32 + DEAD_FLOOR + DEAD_A_FIELD,
        "{held} bytes held"
    );
}

/// A scope puts later fields under what two `push_prefix` calls do, and marks
/// a repeat while the prefixes spell its name alone, a quoted key included.
#[test]
fn a_scope_is_a_name_and_a_dot() {
    let written = |scoped: bool| {
        let mut fields = Fields::new();
        let enter = |fields: &mut Fields<'_>, name: &str, scope: Scope| {
            if scoped {
                fields.push_scope(name, scope);
            } else {
                fields.push_prefix(name);
                match scope {
                    Scope::First => {}
                    Scope::Repeat => fields.repeat(),
                    Scope::Filled => fields.repeat_filled(),
                }
                fields.push_prefix(".");
            }
        };
        let leave = |fields: &mut Fields<'_>| {
            if scoped {
                fields.pop_scope();
            } else {
                fields.pop_prefix();
                fields.pop_prefix();
            }
        };
        enter(&mut fields, "r", Scope::First);
        enter(&mut fields, "a", Scope::First);
        fields.field("x", FieldValue::borrowed(b"1", Hint::Int));
        leave(&mut fields);
        enter(&mut fields, "a", Scope::Filled);
        fields.field("x", FieldValue::borrowed(b"2", Hint::Int));
        enter(&mut fields, r#"["k.l"]"#, Scope::First);
        fields.field("y", FieldValue::borrowed(b"3", Hint::Int));
        leave(&mut fields);
        enter(&mut fields, r#"["k.l"]"#, Scope::Repeat);
        fields.field("y", FieldValue::borrowed(b"4", Hint::Int));
        leave(&mut fields);
        leave(&mut fields);
        leave(&mut fields);
        fields.field("end", FieldValue::borrowed(b"5", Hint::Int));
        let names: Vec<String> = fields.iter().map(|(name, _)| name.to_owned()).collect();
        (names, held(&fields))
    };
    let (names, marks) = written(true);
    let quoted = r#"r.a["k.l"].y"#;
    assert_eq!(names, ["r.a.x", "r.a.x", quoted, quoted, "end"]);
    assert_eq!((names, marks), written(false));
}

/// A sink that wraps `Fields` leaves the fields and the repeat starts a bare
/// `Fields` holds after the same scopes.
#[test]
fn an_edit_sink_leaves_the_fields_of_a_bare_one() {
    let bare = scoped_fields(|fields| walk_scopes(fields));
    let edits = FieldEdits::new();
    let edited = scoped_fields(|fields| walk_scopes(&mut EditSink::new(&edits, fields)));
    assert_eq!(bare.0.len(), 6);
    assert_eq!(edited, bare);
}

/// Two elements whose marks settle out of write order: `a` waits past `b`'s
/// field once its own first field is renamed away or dropped.
fn interleaved() -> Fields<'static> {
    let mut f = Fields::new();
    f.push_prefix("a");
    f.repeat_filled();
    f.pop_prefix();
    f.field_copy("a.x", b"1", Hint::Text);
    f.push_prefix("b");
    f.repeat_filled();
    f.pop_prefix();
    f.field_copy("b.y", b"2", Hint::Text);
    f.field_copy("a.z", b"3", Hint::Text);
    f
}

#[test]
fn marks_that_settle_out_of_order_survive_copy_and_retain() {
    let mut renamed = interleaved();
    renamed.rename(0, "other");
    let mut by_field = FieldByField(Fields::new());
    renamed.write_to(&mut by_field);
    let mut whole = Fields::new();
    renamed.write_to(&mut whole);
    assert_eq!(
        held(&by_field.0),
        held(&whole),
        "a copy by field keeps every mark"
    );
    let mut retained = interleaved();
    retained.retain(|n, _| n != "a.x");
    let marks: Vec<usize> = retained
        .b
        .repeats
        .as_ref()
        .map_or_else(Vec::new, |r| r.marks.iter().map(|m| m.at).collect());
    assert!(marks.is_sorted(), "{marks:?}");
    assert_eq!(held(&retained).len(), 2, "both elements still hold a field");
}

/// A sink on a [`Fields`] that takes each field one at a time, as a sink that
/// rewrites what it receives does, so a test can set a record copied in one
/// step beside the same record copied by field.
#[derive(Default)]
pub(crate) struct FieldByField<'a>(pub(crate) Fields<'a>);

impl<'a> FieldSink<'a> for FieldByField<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.field(name, value);
    }

    fn number(&mut self, name: &str, number: Number) {
        self.0.number(name, number);
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        self.0.field_copy(name, bytes, hint);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.0.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.0.pop_prefix();
    }

    fn repeat(&mut self) {
        self.0.repeat();
    }

    fn repeat_filled(&mut self) {
        self.0.repeat_filled();
    }

    fn mark(&self) -> SinkMark {
        self.0.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.0.rollback(mark);
    }
}

/// The calls an element walk makes: nested scopes, a repeat of each kind, a
/// quoted key and fields at every level.
pub(crate) fn walk_scopes(sink: &mut dyn FieldSink<'static>) {
    let field = |sink: &mut dyn FieldSink<'static>, name: &str, text: &'static str| {
        sink.field(name, FieldValue::borrowed(text.as_bytes(), Hint::Text));
    };
    sink.push_scope("r", Scope::First);
    sink.push_scope("a", Scope::First);
    field(sink, "x", "1");
    sink.pop_scope();
    sink.push_scope("a", Scope::Filled);
    field(sink, "x", "2");
    sink.push_scope(r#"["k.l"]"#, Scope::First);
    field(sink, "y", "3");
    sink.pop_scope();
    sink.push_scope(r#"["k.l"]"#, Scope::Repeat);
    field(sink, "y", "4");
    sink.pop_scope();
    sink.pop_scope();
    field(sink, "z", "5");
    sink.pop_scope();
    field(sink, "end", "6");
}

/// The fields a [`FieldSink`] over `Fields` holds after [`walk_scopes`], and
/// where each repeat starts.
pub(crate) fn scoped_fields(
    read: impl FnOnce(&mut Fields<'static>),
) -> (Vec<(String, Vec<u8>)>, Vec<(usize, String)>) {
    let mut fields = Fields::new();
    read(&mut fields);
    let rows = fields
        .iter()
        .map(|(name, value)| (name.to_owned(), value.bytes.to_vec()))
        .collect();
    let starts = fields
        .repeat_starts()
        .into_iter()
        .map(|(at, name, _)| (at, name.to_owned()))
        .collect();
    (rows, starts)
}
