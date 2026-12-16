// Project:   grippo
// File:      crates/grippo/src/sub/text/windows/command/tests.rs
// Purpose:   Tests for finding net use and net user in Windows command text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use proptest::prelude::*;

use super::super::tests::corpus_command_lines;
use super::{Flags, JsonString, LineCursor, Plain, StringWalk, Word, command_at, escape, words};

const NONE: Flags = Flags(0);

/// Every `net use` and `net user` start in `text`.
fn net_starts(text: &[u8]) -> Vec<usize> {
    (0..text.len())
        .filter(|&p| {
            command_at(text, p, b"net", b"use", false).is_some()
                || command_at(text, p, b"net", b"user", false).is_some()
        })
        .collect()
}

/// The first `net use` in `text`: where it starts and where its arguments do.
fn first_net_use(text: &str) -> Option<(usize, usize)> {
    (0..text.len())
        .find_map(|p| command_at(text.as_bytes(), p, b"net", b"use", false).map(|q| (p, q)))
}

#[test]
fn a_command_starts_after_a_break_in_the_word() {
    for (text, want) in [
        ("net use x", Some((0, 7))),
        ("NET.EXE  USE x", Some((0, 12))),
        (r#""C:\Windows\net.exe" use x"#, Some((12, 24))),
        ("net\tuse", Some((0, 7))),
        (r#"net\" use"#, Some((0, 9))),
        ("v2net use x", Some((2, 9))),
        (r"a\nnet use x", Some((3, 10))),
        (r"\Nnet use x", Some((2, 9))),
        ("internet use x", Some((5, 12))),
        ("dotnet use x", Some((3, 10))),
        ("netstat use x", None),
        ("1netstat use x", None),
        ("cabinet use x", None),
        ("_net use x", None),
        ("netuse x", None),
        ("net user x", None),
    ] {
        assert_eq!(first_net_use(text), want, "{text}");
    }
    // Inside a JSON string a blank may be spelt as its escape.
    for (text, want) in [
        (r"net\tuse x", Some(8)),
        (r"net\u0020use x", Some(12)),
        (r"net\u0009 use", Some(13)),
    ] {
        assert_eq!(
            command_at(text.as_bytes(), 0, b"net", b"use", true),
            want,
            "{text}"
        );
        assert_eq!(
            command_at(text.as_bytes(), 0, b"net", b"use", false),
            None,
            "{text}"
        );
    }
}

#[test]
fn a_line_cursor_resumes_on_its_line_and_restarts_on_another() {
    let text = b"ab\ncde\nf";
    for (cursor, at, want) in [
        (LineCursor::default(), 1, (0, true)),
        (LineCursor::default(), 4, (3, true)),
        (LineCursor::at(0), 2, (0, false)),
        (LineCursor::at(3), 5, (3, false)),
        (LineCursor::at(4), 4, (4, false)),
        // A line break between the cursor and `at`, or `at` before the cursor.
        (LineCursor::at(0), 3, (3, true)),
        (LineCursor::at(1), 4, (3, true)),
        (LineCursor::at(5), 4, (3, true)),
    ] {
        assert_eq!(cursor.start(text, at), want, "{cursor:?} {at}");
    }
    let mut cursor = LineCursor::default();
    assert_eq!(cursor.upto(), None);
    cursor.set(7);
    assert_eq!(cursor.upto(), Some(7));
}

#[test]
fn a_string_walk_finds_starts_inside_json_strings() {
    for (text, needle, want) in [
        (r#"{"c":"net use x"}"#, "net", true),
        (r#"{"c":"say \"hi\" net use"}"#, "net", true),
        (r#"{"c":1,"d":net use}"#, "net", false),
        ("net use x", "net", false),
        ("{\"c\":1}\n{\"c\":\"net use\"}", "net", true),
        (r#"  {"a":"x","b":"net use"}"#, "net", true),
    ] {
        let at = text.find(needle).unwrap();
        assert_eq!(
            StringWalk::default().inside(text.as_bytes(), at),
            want,
            "{text}"
        );
    }
    // One walk over two starts on a line reads each byte once.
    let text = r#"{"a":"net use x","b":net use}"#;
    let mut walk = StringWalk::default();
    let starts: Vec<usize> = text.match_indices("net").map(|(i, _)| i).collect();
    assert_eq!(
        starts
            .iter()
            .map(|&p| walk.inside(text.as_bytes(), p))
            .collect::<Vec<_>>(),
        [true, false]
    );
}

#[test]
fn json_escapes_read_as_the_bytes_they_stand_for() {
    for (text, want) in [
        (r"\n", (b'\n', 2)),
        (r#"\""#, (b'"', 2)),
        (r"\\", (b'\\', 2)),
        (r"\u0041", (b'A', 6)),
        (r"\u00e9", (0x80, 6)),
        (r"\u00zz", (b'\\', 1)),
        (r"\q", (b'\\', 1)),
        ("\\", (b'\\', 1)),
    ] {
        assert_eq!(escape(text.as_bytes(), 0), want, "{text}");
    }
}

/// The words of `line` read from its start, each as its text, flags and the
/// text from its tail on, and where the reading stopped.
fn read(line: &str, split: bool) -> (Vec<(&str, Flags, Option<&str>)>, usize) {
    let starts = net_starts(line.as_bytes());
    let mut words = words::<Plain>(line.as_bytes(), 0, &starts, split);
    let mut out = Vec::new();
    while let Some(w) = words.next_word() {
        out.push((
            &line[w.span.clone()],
            w.flags,
            w.tail.map(|t| &line[t..w.span.end]),
        ));
    }
    (out, words.read_to())
}

const SW: Flags = Flags::SWITCH;
const PR: Flags = Flags::PROMPT;
const EM: Flags = Flags::EMPTY;
const UN: Flags = Flags::UNC;
const DR: Flags = Flags::DRIVE;
const OP: Flags = Flags::UNCLOSED;

/// A line, whether it is read split, its words as [`read`] gives them, and
/// where the reading stopped.
type Row = (
    &'static str,
    bool,
    &'static [(&'static str, Flags, Option<&'static str>)],
    usize,
);

const WORDS: &[Row] = &[
    (
        r"x: \\srv\share p4ss",
        false,
        &[
            ("x:", DR, None),
            (r"\\srv\share", UN, None),
            ("p4ss", NONE, None),
        ],
        19,
    ),
    (
        r#"/user:bob * """#,
        false,
        &[
            ("/user:bob", SW, None),
            ("*", PR, None),
            (r#""""#, EM, None),
        ],
        14,
    ),
    ("a b & c", false, &[("a", NONE, None), ("b", NONE, None)], 4),
    ("a 2>nul", false, &[("a", NONE, None)], 2),
    (
        "a p^&ss",
        false,
        &[("a", NONE, None), ("p^&ss", NONE, None)],
        7,
    ),
    (
        "a ^\n  b",
        false,
        &[("a", NONE, None), ("b", NONE, None)],
        7,
    ),
    (
        "a `\r\n b",
        false,
        &[("a", NONE, None), ("b", NONE, None)],
        7,
    ),
    (
        "pa`\nss",
        false,
        &[("pa", NONE, None), ("ss", NONE, None)],
        6,
    ),
    (
        "pa^\nss x",
        false,
        &[("pa^\nss", NONE, None), ("x", NONE, None)],
        8,
    ),
    ("a\nb", false, &[("a", NONE, None)], 1),
    (
        r#""pa ss" x"#,
        false,
        &[(r#""pa ss""#, NONE, Some(r#"ss""#)), ("x", NONE, None)],
        9,
    ),
    (
        r#""pa""ss" x"#,
        false,
        &[(r#""pa""ss""#, NONE, None), ("x", NONE, None)],
        10,
    ),
    (r#""pa ss"#, false, &[(r#""pa ss"#, OP, Some("ss"))], 6),
    ("\"pa ss\nnext", false, &[("\"pa ss", OP, Some("ss"))], 6),
    ("\"pa ^\nx", false, &[("\"pa ^", OP, Some("^"))], 5),
    ("'p4&net use y: z", false, &[("'p4", OP, None)], 3),
    (
        r#"/user:"bob smith" p"#,
        false,
        &[
            (r#"/user:"bob smith""#, SW, Some(r#"smith""#)),
            ("p", NONE, None),
        ],
        19,
    ),
    (
        r#"/user:"bob smith" p"#,
        true,
        &[(r#"/user:"bob"#, SW, None), ("smith", NONE, None)],
        16,
    ),
    (
        r"/user:'bob '\\srv\my share' p4ss",
        false,
        &[
            (r"/user:'bob '\\srv\my", SW, Some(r"'\\srv\my")),
            ("share'", NONE, None),
            ("p4ss", NONE, None),
        ],
        32,
    ),
    (
        r"/user:'bob '\\srv\my share' p4ss",
        true,
        &[
            ("/user:'bob", SW, None),
            (r"'\\srv\my share'", UN, Some("share'")),
            ("p4ss", NONE, None),
        ],
        32,
    ),
    ("a;b", false, &[("a;b", NONE, None)], 3),
    ("a;net use x", false, &[("a", NONE, None)], 1),
    (
        "p@ss&echo x",
        false,
        &[("p@ss&echo", NONE, None), ("x", NONE, None)],
        11,
    ),
    ("a&net use x", false, &[("a", NONE, None)], 1),
    ("a|b && c", false, &[("a|b", NONE, None)], 4),
    ("*;x", false, &[("*;x", PR, None)], 3),
    (
        "Z: lpt1: abcde: x",
        false,
        &[
            ("Z:", DR, None),
            ("lpt1:", DR, None),
            ("abcde:", NONE, None),
            ("x", NONE, None),
        ],
        17,
    ),
    (r#"x" y"#, false, &[("x", NONE, None)], 1),
    (
        r#""\\srv\a b" p"#,
        false,
        &[(r#""\\srv\a b""#, UN, Some(r#"b""#)), ("p", NONE, None)],
        13,
    ),
    (
        r#"\"p4ss\" x"#,
        false,
        &[(r#"\"p4ss\""#, NONE, None), ("x", NONE, None)],
        10,
    ),
    (
        r#"\"\" x"#,
        false,
        &[(r#"\"\""#, EM, None), ("x", NONE, None)],
        6,
    ),
];

#[test]
fn words_read_quotes_and_separators_the_leak_safe_way() {
    for &(line, split, want, end) in WORDS {
        assert_eq!(
            read(line, split),
            (want.to_vec(), end),
            "{line:?} split {split}"
        );
    }
}

/// Where `at` in `line` lands once `line` is a JSON string's body after `{"c":"`.
fn moved(line: &str, at: usize) -> Option<usize> {
    let len = serde_json::to_string(line.get(..at)?).ok()?.len() - 2;
    Some(r#"{"c":""#.len() + len)
}

/// Every reading of `line`, from its start and from each command in it, read
/// again inside a JSON string: the same words, each moved where the escapes
/// put it.
fn reads_the_same_inside_json(line: &str) -> Result<(), String> {
    let json = format!(
        r#"{{"c":{}}}"#,
        serde_json::to_string(line).map_err(|e| e.to_string())?
    );
    let (plain, spelt) = (line.as_bytes(), json.as_bytes());
    let (ps, js) = (net_starts(plain), net_starts(spelt));
    let mv = |at: usize| moved(line, at).ok_or_else(|| format!("{at} splits a character"));
    if ps.iter().map(|&p| mv(p)).collect::<Result<Vec<_>, _>>()? != js {
        return Err(format!("starts {ps:?} moved aren't {js:?}"));
    }
    let froms = ps.iter().filter_map(|&p| {
        command_at(plain, p, b"net", b"use", false)
            .or_else(|| command_at(plain, p, b"net", b"user", false))
    });
    for from in std::iter::once(0).chain(froms) {
        for split in [false, true] {
            let mut a = words::<Plain>(plain, from, &ps, split);
            let mut b = words::<JsonString>(spelt, mv(from)?, &js, split);
            loop {
                let want = match a.next_word() {
                    Some(w) => Some(Word {
                        span: mv(w.span.start)?..mv(w.span.end)?,
                        flags: w.flags,
                        tail: w.tail.map(mv).transpose()?,
                        cut: w.cut.map(mv).transpose()?,
                        through: w.through.map(mv).transpose()?,
                    }),
                    None => None,
                };
                let got = b.next_word();
                if want != got {
                    return Err(format!("from {from} split {split}: {want:?} != {got:?}"));
                }
                if got.is_none() {
                    break;
                }
            }
            if mv(a.read_to())? != b.read_to() {
                return Err(format!(
                    "from {from}: read to {} and {}",
                    a.read_to(),
                    b.read_to()
                ));
            }
        }
    }
    Ok(())
}

/// The real command lines read the same as text and inside a JSON string.
#[test]
fn real_command_lines_read_the_same_inside_json() {
    let lines = corpus_command_lines();
    assert!(lines.len() >= 100, "{} command lines", lines.len());
    for line in &lines {
        assert_eq!(reads_the_same_inside_json(line), Ok(()), "{line}");
    }
}

/// An even backslash run leaves its `"` bare in a JSON string as in text.
#[test]
fn an_even_backslash_run_reads_the_same_inside_json() {
    for line in [
        r#"*\\"" "#,
        r#"net use x: \\srv\s p\\"4 s" y"#,
        r#"a\\\"" b"#,
    ] {
        assert_eq!(reads_the_same_inside_json(line), Ok(()), "{line}");
    }
}

static PIECES: [&str; 26] = [
    "net use ",
    "net user ",
    " ",
    "\t",
    "a",
    "p4",
    "\"",
    "'",
    "\\",
    r"\\srv\s",
    "^",
    "`",
    "\n",
    "\r\n",
    ";",
    "&",
    "|",
    ">",
    "*",
    "/user:",
    "x:",
    "\"\"",
    r"\n",
    "\u{e9}",
    "2",
    ":",
];

proptest! {
    #[test]
    fn generated_lines_read_the_same_inside_json(
        pieces in proptest::collection::vec(proptest::sample::select(&PIECES[..]), 0..24),
    ) {
        let line = pieces.concat();
        // Plain ends a word before a `\"` that may close a JSON string, which a
        // decoded string can't hold.
        let bytes = line.as_bytes();
        prop_assume!(!bytes.windows(2).enumerate().any(|(i, w)| {
            w == b"\\\""
                && matches!(bytes.get(i + 2), None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']' | b':' | b'\\'))
        }));
        let read = reads_the_same_inside_json(&line);
        prop_assert!(read.is_ok(), "{line:?}: {read:?}");
    }
}
