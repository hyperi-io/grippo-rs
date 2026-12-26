// Project:   grippo
// File:      crates/grippo/src/sub/core/path/tests.rs
// Purpose:   Field names written and read back, key by key
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Field names written and read back, key by key.

use std::borrow::Cow;

use proptest::prelude::*;

use super::*;

fn joined(keys: &[&str]) -> String {
    let mut name = String::new();
    for key in keys {
        push_key(&mut name, key);
    }
    name
}

fn read(name: &str) -> Vec<String> {
    keys(name).map(Cow::into_owned).collect()
}

#[test]
fn a_key_holding_a_path_byte_is_quoted_and_reads_back_as_one_key() {
    let cases: &[(&[&str], &str)] = &[
        (&["a", "b"], "a.b"),
        (&["a.b"], r#"["a.b"]"#),
        (&["labels", "app.kind"], r#"labels["app.kind"]"#),
        (&["a.b", "c"], r#"["a.b"].c"#),
        (&["a[0]"], r#"["a[0]"]"#),
        (&["x]"], r#"["x]"]"#),
        (&[r#"say "hi""#], r#"["say \"hi\""]"#),
        (&[r"back\slash.x"], r#"["back\\slash.x"]"#),
        (&["tab\t.x"], r#"["tab\u0009.x"]"#),
        (&["us\u{1f}.x"], r#"["us\u001f.x"]"#),
        (&[r"plain\back"], r"plain\back"),
        (&[""], r#"[""]"#),
        (&["", "b"], r#"[""].b"#),
        (&["a", ""], r#"a[""]"#),
        (&["a", "", "b"], r#"a[""].b"#),
        (
            &["\u{e9}t\u{e9}", "\u{e7}.\u{f8}"],
            "\u{e9}t\u{e9}[\"\u{e7}.\u{f8}\"]",
        ),
    ];
    for &(keys, want) in cases {
        let name = joined(keys);
        assert_eq!(name, want, "{keys:?}");
        assert_eq!(read(&name), keys, "{name}");
        assert_eq!(
            Path::parse(&name),
            Path::from_keys(keys.iter().copied()),
            "{name}"
        );
        let path = Path::from_keys(keys.iter().copied()).unwrap();
        assert_eq!(path.to_string(), want, "{keys:?}");
    }
    let indexed = Path::parse(r#"a[0]["b.c"][12]"#).unwrap();
    assert_eq!(indexed.to_string(), r#"a[0]["b.c"][12]"#);
}

/// Display is for messages: a pointer's key-or-index step and a whole-key-first
/// path show as text that reads back as another path.
#[test]
fn display_reads_back_only_for_paths_parse_and_from_keys_make() {
    let pointer = Path::from_pointer("/a/0").unwrap();
    assert_eq!(pointer.to_string(), "a.0");
    assert_ne!(Path::parse(&pointer.to_string()).unwrap(), pointer);
    let dotted = Path::whole_key_first("a.b").unwrap();
    assert_eq!(dotted.to_string(), "a.b");
    assert_ne!(Path::parse(&dotted.to_string()).unwrap(), dotted);
    assert_eq!(Path::from_pointer("").unwrap().to_string(), "");
    for text in ["a.b", r#"a["b.c"][2]"#, r#"[""].x"#] {
        let path = Path::parse(text).unwrap();
        assert_eq!(Path::parse(&path.to_string()).unwrap(), path, "{text}");
    }
}

#[test]
fn to_steps_lists_a_path_by_key_and_index_or_says_it_has_no_one_list() {
    use PathStep::{Index, Key};
    let listed: &[(&str, &[PathStep<'_>])] = &[
        ("a", &[Key("a")]),
        ("a.b", &[Key("a"), Key("b")]),
        (
            r#"a["b.c"][2].d"#,
            &[Key("a"), Key("b.c"), Index(2), Key("d")],
        ),
        ("a[0]", &[Key("a"), Index(0)]),
        (r#"["a"][1]"#, &[Key("a"), Index(1)]),
        (r#"[""]"#, &[Key("")]),
    ];
    for &(text, want) in listed {
        let path = Path::parse(text).unwrap();
        assert_eq!(path.to_steps().as_deref(), Some(want), "{text}");
    }
    let keys = Path::from_keys(["a", "0"]).unwrap();
    assert_eq!(keys.to_steps(), Some(vec![Key("a"), Key("0")]));
    assert_eq!(
        Path::from_pointer("/a/b").unwrap().to_steps(),
        Some(vec![Key("a"), Key("b")])
    );
    assert_eq!(Path::from_pointer("/a/0").unwrap().to_steps(), None);
    assert_eq!(Path::from_pointer("").unwrap().to_steps(), Some(vec![]));
    assert_eq!(Path::whole_key_first("a.b").unwrap().to_steps(), None);
}

#[test]
fn a_name_no_parser_quoted_splits_at_its_dots() {
    let cases: &[(&str, &[&str])] = &[
        ("a.b.c", &["a", "b", "c"]),
        ("a", &["a"]),
        ("a.", &["a", ""]),
        ("", &[""]),
        ("a[0].b", &["a[0]", "b"]),
        ("a[\"b", &["a[\"b"]),
        (r#"["a"]x"#, &[r#"["a"]x"#]),
        (r#"["a"]x.y"#, &[r#"["a"]x"#, "y"]),
        (r#"a["b"]["c"]"#, &["a", "b", "c"]),
        (r#"a.["b"]"#, &["a", "b"]),
        (r#"["\q"].b"#, &[r#"["\q"]"#, "b"]),
    ];
    for &(name, want) in cases {
        assert_eq!(read(name), want, "{name}");
    }
}

#[test]
fn canonical_writes_a_needless_quote_plain() {
    let cases: &[(&str, &str)] = &[
        ("a.b", "a.b"),
        (r#"a["b"]"#, "a.b"),
        (r#"a.["b"]"#, "a.b"),
        (r#"a[""]"#, r#"a[""]"#),
        (r#"[""].b"#, r#"[""].b"#),
        (r#"a["b.c"]"#, r#"a["b.c"]"#),
        (r#"["a.b"].c"#, r#"["a.b"].c"#),
        ("a[0]", "a[0]"),
    ];
    for &(name, want) in cases {
        assert_eq!(canonical(name), want, "{name}");
    }
    assert!(matches!(canonical("a.b"), Cow::Borrowed(_)));
}

#[test]
fn below_takes_a_dot_or_a_quoted_key() {
    let cases: &[(&str, Option<&str>)] = &[
        (".b", Some("b")),
        (r#"["b.c"]"#, Some(r#"["b.c"]"#)),
        (r#"["b.c"].d"#, Some(r#"["b.c"].d"#)),
        ("[0]", None),
        ("b", None),
        ("", None),
    ];
    for &(rest, want) in cases {
        assert_eq!(below(rest), want, "{rest}");
    }
}

proptest! {
    #[test]
    fn any_keys_join_and_read_back(
        keys in prop::collection::vec("[a-c.\\[\\]\"\\\\\t ]{0,6}", 1..5)
    ) {
        let name = joined(&keys.iter().map(String::as_str).collect::<Vec<_>>());
        prop_assert_eq!(read(&name), keys.as_slice());
        let path = Path::from_keys(keys).unwrap();
        prop_assert_eq!(path.to_string(), name.as_str());
        prop_assert_eq!(Path::parse(&name), Ok(path));
    }
}

proptest! {
    /// A key of a run is the text `std::str::from_utf8` gives that slice, for a run
    /// of any bytes, of ASCII, and of valid text cut inside its characters.
    #[test]
    fn a_run_reads_each_key_as_std_reads_the_slice(
        run in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..24),
            "[ -~]{0,24}".prop_map(String::into_bytes),
            "\\PC{0,12}".prop_map(String::into_bytes),
        ],
        from in 0_usize..32,
        to in 0_usize..32,
    ) {
        let keys = KeyRun::new(&run);
        for at in [from..to, from.min(to)..from.max(to)] {
            let want = run.get(at.clone()).and_then(|b| std::str::from_utf8(b).ok());
            prop_assert_eq!(keys.key(at), want);
        }
    }
}

/// The word compare agrees with `==` on spans of corpus records, as they are and with one byte
/// changed at each place.
#[test]
fn the_word_compare_agrees_with_equality() {
    let mut checked = 0;
    grippo_testkit::corpus::for_each_record("json", |r| {
        let bytes = &r.bytes[..r.bytes.len().min(48)];
        for len in 0..=bytes.len() {
            let a = &bytes[..len];
            let mut b = a.to_vec();
            assert!(same_bytes(a, &b), "{a:?}");
            for at in 0..len {
                b[at] ^= 0x20;
                assert!(!same_bytes(a, &b), "{a:?} at {at}");
                b[at] = a[at];
                checked += 1;
            }
            assert_eq!(
                same_bytes(a, &bytes[..len.saturating_sub(1)]),
                len == 0,
                "{a:?}"
            );
        }
    });
    assert!(checked > 1_000, "{checked} compares");
}

/// `escapes_ok` says what `unescape` says of a string with no raw control byte, from its first
/// backslash on.
#[test]
fn escapes_ok_reads_each_escape_as_unescape_does() {
    let cases: &[(&str, bool)] = &[
        (r"", true),
        (r"\n", true),
        (r#"\"\\\/\b\f\n\r\t"#, true),
        (r"\u00e9 and more \u0041", true),
        (r"\ud83d\ude00", true),
        (r"\ud83d\ude00 tail \n", true),
        (r"\n caf\u00e9, then plain text", true),
        (r"\", false),
        (r"\x", false),
        (r"\u", false),
        (r"\u12", false),
        (r"\u12g4", false),
        (r"\ud83d", false),
        (r"\ud83dx", false),
        (r"\ud83dA", false),
        (r"\ude00", false),
        (r"\n\q", false),
        (r"\n text \u12", false),
    ];
    for &(raw, want) in cases {
        assert_eq!(escapes_ok(raw.as_bytes()), want, "{raw}");
        assert_eq!(unescape(raw.as_bytes(), |_| {}).is_ok(), want, "{raw}");
    }
}

proptest! {
    #[test]
    fn escapes_ok_agrees_with_unescape(body in "[\\\\a-fuUnrtbf0-9d\"/ ]{0,18}") {
        let raw = format!("\\{body}");
        prop_assert_eq!(
            escapes_ok(raw.as_bytes()),
            unescape(raw.as_bytes(), |_| {}).is_ok(),
            "{}", raw
        );
        for text in [
            format!("[\"{body}\"]"),
            format!("[\"{body}\"].b"),
            format!("[\"{body}\"][\"c\"]"),
            format!("[\"{body}\"]b"),
            format!("[\"{body}\u{1}\"]"),
        ] {
            prop_assert_eq!(opens_with_a_part(&text), quoted_part(&text).is_some(), "{}", text);
        }
    }
}
