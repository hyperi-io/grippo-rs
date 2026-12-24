// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/kv/elasticsearch/tests/delimiters.rs
// Purpose:   Tests of the Elasticsearch kv reading's Java regex delimiters
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The delimiters as Java regexes. Each answer in the table comes from the
//! processor's loop under the JDK, over a line written for the test.

use super::super::super::WORK;
use super::*;

/// A processor's delimiters and the lines it reads.
struct Regexes {
    pair: Option<&'static str>,
    pair_pattern: Option<&'static str>,
    separator_pattern: Option<&'static str>,
    /// `trim_key` and `trim_value`.
    trim: &'static str,
    strip_brackets: bool,
    rows: Rows,
}

fn settings(pair_pattern: Option<&str>, separator_pattern: Option<&str>) -> KvConfig {
    KvConfig {
        reading: KvReading::Elasticsearch,
        pair: Some(",".to_owned()),
        pair_pattern: pair_pattern.map(str::to_owned),
        separator_pattern: separator_pattern.map(str::to_owned),
        ..KvConfig::default()
    }
}

const REGEXES: [Regexes; 24] = [
    // A comma before a key and a colon, with a value_split of a colon and spaces.
    Regexes {
        pair: None,
        pair_pattern: Some(r",(?=[A-za-z1-9\s]+:)"),
        separator_pattern: Some(r":\s*"),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "Group: 7, Interface: eth1, Reason: slow, then stalled, Peer: 192.0.2.9",
                Some(&[
                    ("Group", "7"),
                    (" Interface", "eth1"),
                    (" Reason", "slow, then stalled"),
                    (" Peer", "192.0.2.9"),
                ]),
            ),
            ("A: 1, Zone0: 2", Some(&[("A", "1, Zone0: 2")])),
            (
                "a: 1, x_y: 2, [k]: 3",
                Some(&[("a", "1"), (" x_y", "2"), (" [k]", "3")]),
            ),
            ("Note: none", Some(&[("Note", "none")])),
            ("Note: none,", Some(&[("Note", "none,")])),
            (
                "Name: x, Id: 5, , Z: 6",
                Some(&[("Name", "x"), (" Id", "5, "), (" Z", "6")]),
            ),
            ("a: 1,b: 2", Some(&[("a", "1"), ("b", "2")])),
            ("Reason: a, b: c", Some(&[("Reason", "a"), (" b", "c")])),
        ],
    },
    // A comma and a space before a key and an equals sign.
    Regexes {
        pair: None,
        pair_pattern: Some(r", (?=[^,=]+=)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "Node=alpha, Peer Address=192.0.2.3, Reason=no answer, retry later, Code=5",
                Some(&[
                    ("Node", "alpha"),
                    ("Peer Address", "192.0.2.3"),
                    ("Reason", "no answer, retry later"),
                    ("Code", "5"),
                ]),
            ),
            ("a=1, b=2, c=3", Some(&[("a", "1"), ("b", "2"), ("c", "3")])),
            ("a=1, b, c=3", Some(&[("a", "1, b"), ("c", "3")])),
            ("a=1,  b=2", Some(&[("a", "1"), (" b", "2")])),
            ("a=1, =2", Some(&[("a", "1, =2")])),
            ("a=1,b=2", Some(&[("a", "1,b=2")])),
        ],
    },
    // Whitespace or a group separator before a key, and an equals sign no backslash escapes.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?:\s+|\x1d)(?=[^\s\x1d]+=)"),
        separator_pattern: Some(r"(?<!\\)="),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=59 success=yes comm=\"ls\" key=(null)",
                Some(&[
                    ("type", "SYSCALL"),
                    ("msg", "audit(1700000000.123:42):"),
                    ("arch", "c000003e"),
                    ("syscall", "59"),
                    ("success", "yes"),
                    ("comm", "\"ls\""),
                    ("key", "(null)"),
                ]),
            ),
            (
                "a=1\u{1d}b=2 c=3",
                Some(&[("a", "1"), ("b", "2"), ("c", "3")]),
            ),
            ("a=1   b=2", Some(&[("a", "1"), ("b", "2")])),
            ("a=1 b 2 c=3", Some(&[("a", "1 b 2"), ("c", "3")])),
            ("msg=a\\=b c=d", Some(&[("msg", "a\\=b"), ("c", "d")])),
            ("a\\=b=c d=e", Some(&[("a\\=b", "c"), ("d", "e")])),
            ("a=1  ", Some(&[("a", "1  ")])),
            ("a=1\tb=2", Some(&[("a", "1"), ("b", "2")])),
            ("a=1 é=2", Some(&[("a", "1"), ("é", "2")])),
        ],
    },
    // Whitespace before a key.
    Regexes {
        pair: None,
        pair_pattern: Some(r"\s+(?=[^\s]+=)"),
        separator_pattern: Some(r"(?<!\\)="),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=59 success=yes comm=\"ls\" key=(null)",
                Some(&[
                    ("type", "SYSCALL"),
                    ("msg", "audit(1700000000.123:42):"),
                    ("arch", "c000003e"),
                    ("syscall", "59"),
                    ("success", "yes"),
                    ("comm", "\"ls\""),
                    ("key", "(null)"),
                ]),
            ),
            ("a=1   b=2", Some(&[("a", "1"), ("b", "2")])),
            ("a=1 b 2 c=3", Some(&[("a", "1 b 2"), ("c", "3")])),
            ("msg=a\\=b c=d", Some(&[("msg", "a\\=b"), ("c", "d")])),
            ("a=1  ", Some(&[("a", "1  ")])),
            ("a=1", Some(&[("a", "1")])),
            ("b=2", Some(&[("b", "2")])),
        ],
    },
    // A `; ` after a closing quote that no backslash escapes, and one or two colons between a key and a quote.
    Regexes {
        pair: None,
        pair_pattern: Some(r#"(?<!\\")(?<="); (?=\w)"#),
        separator_pattern: Some(r#"(?i)(?<=[0-9a-z]):{1,2}(?=")"#),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "action:\"Drop\"; rule::\"12\"; msg:\"a; b\"; src:\"192.0.2.9\"",
                Some(&[
                    ("action", "\"Drop\""),
                    ("rule", "\"12\""),
                    ("msg", "\"a; b\""),
                    ("src", "\"192.0.2.9\""),
                ]),
            ),
            (
                "msg:\"say \\\"x\\\"; ok\"; src:\"1\"",
                Some(&[("msg", "\"say \\\"x\\\"; ok\""), ("src", "\"1\"")]),
            ),
            ("A:\"x\"; B:\"y\"", Some(&[("A", "\"x\""), ("B", "\"y\"")])),
            (
                "action:\"Drop\";rule:\"12\"",
                Some(&[("action", "\"Drop\";rule:\"12\"")]),
            ),
            ("action:\"Drop\"; ", Some(&[("action", "\"Drop\"; ")])),
            (
                "KEY:\"v\"; k2:\"w\"",
                Some(&[("KEY", "\"v\""), ("k2", "\"w\"")]),
            ),
            (
                "a-b:\"x\"; c:\"y\"",
                Some(&[("a-b", "\"x\""), ("c", "\"y\"")]),
            ),
            ("a:::\"x\"", None),
        ],
    },
    // The same pair delimiter, with an equals sign before a quote.
    Regexes {
        pair: None,
        pair_pattern: Some(r#"(?<!\\")(?<="); (?=\w)"#),
        separator_pattern: Some(r#"(?i)(?<=[0-9a-z])=(?=")"#),
        trim: "",
        strip_brackets: false,
        rows: &[
            ("action=\"Drop\"; rule=\"12\"; msg=\"a=b\"; k=v", None),
            (
                "action=\"Drop\"; rule=\"12\"",
                Some(&[("action", "\"Drop\""), ("rule", "\"12\"")]),
            ),
            ("A=\"x\"; B=\"y\"", Some(&[("A", "\"x\""), ("B", "\"y\"")])),
        ],
    },
    // A colon after a letter only.
    Regexes {
        pair: None,
        pair_pattern: Some(r#"(?<!\\")(?<="); (?=\w)"#),
        separator_pattern: Some(r#"(?i)(?<=[a-z]):{1,2}(?=")"#),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "ab:\"x\"; cd::\"y\"",
                Some(&[("ab", "\"x\""), ("cd", "\"y\"")]),
            ),
            ("a1:\"x\"", None),
            (
                "AB:\"x\"; Cd:\"y\"",
                Some(&[("AB", "\"x\""), ("Cd", "\"y\"")]),
            ),
        ],
    },
    // An equals sign after a letter only.
    Regexes {
        pair: None,
        pair_pattern: Some(r#"(?<!\\")(?<="); (?=\w)"#),
        separator_pattern: Some(r#"(?i)(?<=[a-z])=(?=")"#),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "ab=\"x\"; cd=\"y\"",
                Some(&[("ab", "\"x\""), ("cd", "\"y\"")]),
            ),
            ("a1=\"x\"", None),
            (
                "AB=\"x\"; Cd=\"y\"",
                Some(&[("AB", "\"x\""), ("Cd", "\"y\"")]),
            ),
        ],
    },
    // A key and its value apart at a colon, a bracketed number and a space before a quote.
    Regexes {
        pair: None,
        pair_pattern: Some(r"\|"),
        separator_pattern: Some(r":\S\d+\S(?= ')"),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "name:[123] 'abc'|id:(45) 'x'",
                Some(&[("name", " 'abc'"), ("id", " 'x'")]),
            ),
            ("name:a1234 'q'", Some(&[("name", " 'q'")])),
            ("name:[abc] 'x'", None),
            ("name:a12 34 'x'", None),
            ("name:[1]  'x'", None),
            ("name:[12x] 'abc'", None),
        ],
    },
    // The same, with the space inside the match.
    Regexes {
        pair: None,
        pair_pattern: Some(r"\|"),
        separator_pattern: Some(r#":\S\d+\S (?=")"#),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "name:[123] \"abc\"|id:(45) \"x\"",
                Some(&[("name", "\"abc\""), ("id", "\"x\"")]),
            ),
            ("name:a1234 \"q\"", Some(&[("name", "\"q\"")])),
            ("name:[abc] \"x\"", None),
            ("name:[12]  \"x\"", None),
        ],
    },
    // Either separator, with the spaces around it.
    Regexes {
        pair: Some(r","),
        pair_pattern: None,
        separator_pattern: Some(r"\s*=\s*|:\s*"),
        trim: r" ",
        strip_brackets: false,
        rows: &[
            (
                "a = 1,b : 2,c=3:4",
                Some(&[("a", "1"), ("b", "2"), ("c", "3:4")]),
            ),
            ("a:1,b=2", Some(&[("a", "1"), ("b", "2")])),
            (" a = 1 , b = 2 ", Some(&[("a", "1"), ("b", "2")])),
            ("a=1,b", None),
        ],
    },
    // A colon or an equals sign.
    Regexes {
        pair: Some(r","),
        pair_pattern: None,
        separator_pattern: Some(r"[:=]"),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a:1,b=2,c=d:e,f:g=h",
                Some(&[("a", "1"), ("b", "2"), ("c", "d:e"), ("f", "g=h")]),
            ),
            ("a,b=1", None),
            ("=a,b=1", Some(&[("b", "1")])),
        ],
    },
    // An equals sign and its spaces.
    Regexes {
        pair: Some(r","),
        pair_pattern: None,
        separator_pattern: Some(r"\s*=\s*"),
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a = 1,b= 2,c =3",
                Some(&[("a", "1"), ("b", "2"), ("c", "3")]),
            ),
            ("a = 1,b= 2,c =3,d", None),
            ("a==b", Some(&[("a", "=b")])),
        ],
    },
    // A colon and its spaces.
    Regexes {
        pair: Some(r","),
        pair_pattern: None,
        separator_pattern: Some(r":\s*"),
        trim: "",
        strip_brackets: false,
        rows: &[
            ("a: 1,b:2", Some(&[("a", "1"), ("b", "2")])),
            ("a: 1,b:2,c", None),
            ("a::b", Some(&[("a", ":b")])),
        ],
    },
    // An equals sign that no backslash escapes.
    Regexes {
        pair: Some(r","),
        pair_pattern: None,
        separator_pattern: Some(r"(?<!\\)="),
        trim: "",
        strip_brackets: false,
        rows: &[
            ("a\\=b=c,d=e\\=f", Some(&[("a\\=b", "c"), ("d", "e\\=f")])),
            ("a\\=b=c,d=e\\=f,g\\=h", None),
            ("a=\\=", Some(&[("a", "\\=")])),
        ],
    },
    // A lookbehind of a character that takes two bytes.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?<=é), (?=\w)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=é, b=1, c=é, d=2",
                Some(&[("a", "é"), ("b", "1, c=é"), ("d", "2")]),
            ),
            ("a=日, b=1", Some(&[("a", "日, b=1")])),
            ("é=1, b=2", Some(&[("é", "1, b=2")])),
        ],
    },
    // A lookbehind of two branches.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?<=ab|cd),"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=ab,b=1,c=cd,d=2",
                Some(&[("a", "ab"), ("b", "1,c=cd"), ("d", "2")]),
            ),
            ("a=b,b=1", Some(&[("a", "b,b=1")])),
            ("ab,=1", None),
        ],
    },
    // A negative lookbehind.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?<!ab),"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=ab,b=1,c=2,d=3",
                Some(&[("a", "ab,b=1"), ("c", "2"), ("d", "3")]),
            ),
            ("a=1,b=2", Some(&[("a", "1"), ("b", "2")])),
        ],
    },
    // A negative lookahead.
    Regexes {
        pair: None,
        pair_pattern: Some(r",(?!\s)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=1,b=2, c=3,d=4",
                Some(&[("a", "1"), ("b", "2, c=3"), ("d", "4")]),
            ),
            ("a=1, b=2", Some(&[("a", "1, b=2")])),
            ("a=1,b=2,", Some(&[("a", "1"), ("b", "2")])),
        ],
    },
    // A lookahead and a negative one.
    Regexes {
        pair: None,
        pair_pattern: Some(r",(?=\w)(?!\d)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=1,b=2,3=4,c=5",
                Some(&[("a", "1"), ("b", "2,3=4"), ("c", "5")]),
            ),
            ("a=1,b=2", Some(&[("a", "1"), ("b", "2")])),
            ("a=1,_=2", Some(&[("a", "1"), ("_", "2")])),
        ],
    },
    // A lookahead that folds ASCII case.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?i);(?=AND)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            (
                "a=1;AND b=2;and c=3;An d=4",
                Some(&[("a", "1"), ("AND b", "2"), ("and c", "3;An d=4")]),
            ),
            ("a=1;AnD b=2", Some(&[("a", "1"), ("AnD b", "2")])),
        ],
    },
    // A lookahead of a key, with strip_brackets.
    Regexes {
        pair: None,
        pair_pattern: Some(r"; (?=\w+=)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: true,
        rows: &[
            (
                "a=(x); b=[y]; c='z'",
                Some(&[("a", "x"), ("b", "y"), ("c", "z")]),
            ),
            ("a=(x ; b=y)", Some(&[("a", "x "), ("b", "y")])),
            ("a=x; b=\"y\"", Some(&[("a", "x"), ("b", "y")])),
        ],
    },
    // `\s` and `\w` are ASCII: a no-break space and an accented letter are neither.
    Regexes {
        pair: None,
        pair_pattern: Some(r"\s+(?=\w+=)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            ("a=1\u{a0}b=2", Some(&[("a", "1\u{a0}b=2")])),
            ("a=1 b=2", Some(&[("a", "1"), ("b", "2")])),
            ("a=1 é=2", Some(&[("a", "1 é=2")])),
            ("a=1 bé=2", Some(&[("a", "1 bé=2")])),
        ],
    },
    // `(?i)` folds ASCII only: a Kelvin sign is not a `k`.
    Regexes {
        pair: None,
        pair_pattern: Some(r"(?i)\s+(?=k=|K=)"),
        separator_pattern: None,
        trim: "",
        strip_brackets: false,
        rows: &[
            ("a=1 k=2", Some(&[("a", "1"), ("k", "2")])),
            ("a=1 K=2", Some(&[("a", "1"), ("K", "2")])),
            ("a=1 \u{212a}=2", Some(&[("a", "1 \u{212a}=2")])),
        ],
    },
];

#[test]
fn java_regex_delimiters_split_as_the_processor_splits() {
    for r in &REGEXES {
        let mut config = settings(r.pair_pattern, r.separator_pattern);
        config.pair = r.pair.map(str::to_owned);
        config.strip_brackets = r.strip_brackets;
        let parser = Kv::from_config(&config).expect("the settings build");
        assert_rows(&parser, &edits(r.trim, r.trim), r.rows);
    }
}

/// What a pattern can't run exactly is refused by name, as either delimiter.
#[test]
fn a_pattern_that_cannot_run_exactly_is_refused() {
    let rows = [
        ("a(?=b)c", "lookaround that isn't"),
        ("(?=a)b", "lookaround that isn't"),
        ("a(?<=b)", "lookaround that isn't"),
        ("(?<=a+),", "no longest match"),
        ("(?<=a*),", "no longest match"),
        (r"(a)\1", "isn't a Java regex"),
        ("^a", "anchor"),
        (r"a\b", "anchor"),
        ("a$", "anchor"),
        ("a|b(?=c)", "has a |"),
        (r"\s+(?!x)", "negative lookahead"),
        (r"\s+(?=a)(?=b)", "negative lookahead, or more than one"),
        (",(?=\\s*)", "no bytes"),
        ("(?=a)", "lookaround alone"),
        ("(?<=a)(?=b)", "lookaround alone"),
        ("(a", "never closes"),
        ("a)", "no group to close"),
        ("[a", "never closes"),
        (r"a(?=\G)", "anchor"),
        (r"(?<=\p{Foo}),", "can't measure"),
        (r"(?<=(?<=a)b),", "lookaround that isn't"),
    ];
    for (pattern, why) in rows {
        let as_pair = Kv::from_config(&settings(Some(pattern), None)).expect_err(pattern);
        let as_separator = Kv::from_config(&settings(None, Some(pattern))).expect_err(pattern);
        for (which, err) in [
            ("pair_pattern", as_pair),
            ("separator_pattern", as_separator),
        ] {
            let KvConfigError::ElasticsearchPattern {
                which: got,
                why: said,
            } = &err
            else {
                panic!("{pattern:?} as {which}: {err}");
            };
            assert_eq!(*got, which, "{pattern:?}");
            assert!(said.contains(why), "{pattern:?} as {which}: {said}");
        }
    }
    for pattern in [r"\s*", "(?:a|)", "x?"] {
        let err = Kv::from_config(&settings(Some(pattern), None)).expect_err(pattern);
        assert!(
            matches!(
                err,
                KvConfigError::EmptyMatch {
                    which: "pair_pattern"
                }
            ),
            "{pattern:?}: {err}"
        );
    }
}

/// `next_key` and `escape` read under `pairs` only, and `pair` or
/// `pair_pattern` must be set.
#[test]
fn the_regex_reading_takes_its_own_settings() {
    let mut config = settings(Some(","), None);
    config.next_key = true;
    assert!(matches!(
        Kv::from_config(&config),
        Err(KvConfigError::PatternReading)
    ));
    let mut config = settings(Some(","), None);
    config.escape = Some('\\');
    assert!(matches!(
        Kv::from_config(&config),
        Err(KvConfigError::PatternReading)
    ));
    let mut config = settings(None, Some(":"));
    config.pair = None;
    assert!(matches!(
        Kv::from_config(&config),
        Err(KvConfigError::ElasticsearchReading { .. })
    ));
    config.pair_pattern = Some(",".to_owned());
    assert!(Kv::from_config(&config).is_ok());
}

/// A line is read in time linear in its length: the bytes the searches may
/// read stay within a small multiple of it, and a pattern that makes each
/// match read to the end of the line fails the line with `Limit`.
#[test]
fn searches_stay_linear_on_long_lines() {
    let patterns = [
        ", (?=[^,=]+=)",
        r"(?:\s+|\x1d)(?=[^\s\x1d]+=)",
        r"\s+(?=[^\s]+=)",
        r"(?<=\w), (?=\w+=)",
    ];
    for pattern in patterns {
        let parser = Kv::from_config(&settings(Some(pattern), None)).expect("it builds");
        let joiner = if pattern.contains(',') { ", " } else { " " };
        let (mut small, mut large) = (0, 0);
        for (n, work) in [(2_000, &mut small), (20_000, &mut large)] {
            let line = (0..n)
                .map(|i| format!("k{i}=v{i}"))
                .collect::<Vec<_>>()
                .join(joiner);
            WORK.with(|w| w.set((0, 0)));
            let mut out = Fields::new();
            let got = parser.parse(line.as_bytes(), &mut out);
            *work = WORK.with(std::cell::Cell::get).0;
            assert!(got.is_ok(), "{pattern}: {got:?}");
            assert!(
                *work <= 8 * line.len(),
                "{pattern}: {work} bytes for {}",
                line.len()
            );
        }
        // Ten times the line, about ten times the bytes read.
        assert!(large <= 12 * small, "{pattern}: {small} then {large}");
    }
}

#[test]
fn a_match_that_reads_to_the_end_each_time_fails_the_line_with_a_limit() {
    for pattern in [r"\s+(?=.*=)", r"\s(?=.*=)", r"(?<=1)\s(?=.*=)"] {
        let parser = Kv::from_config(&settings(Some(pattern), None)).expect("it builds");
        let mut counts = Vec::new();
        for pairs in [500, 2_000] {
            let line = format!("{}b=1", "a=1 ".repeat(pairs));
            let mut out = Fields::new();
            WORK.with(|w| w.set((0, 0)));
            let got = parser.parse(line.as_bytes(), &mut out);
            let work = WORK.with(std::cell::Cell::get).0;
            assert!(
                matches!(got, Err(ParseError::Limit { .. })),
                "{pattern}: {got:?}"
            );
            assert_eq!(out.len(), 0, "{pattern} wrote fields and failed");
            assert!(
                work <= (SEARCH_BUDGET + 1) * line.len(),
                "{pattern}: {work} bytes for {}",
                line.len()
            );
            counts.extend(grippo_testkit::instructions::user_instructions(|| {
                let _ = parser.parse(line.as_bytes(), &mut out);
            }));
        }
        // The charge is what a search says it reads, so the instructions hold it to that.
        if let [small, large] = counts[..] {
            assert!(large <= 6 * small, "{pattern}: {small} then {large}");
        }
    }
}

/// A run of the delimiter with no key after it reads once.
#[test]
fn a_long_run_of_blanks_with_no_key_after_it_is_one_value() {
    let parser = Kv::from_config(&settings(Some(r"\s+(?=[^\s]+=)"), None)).expect("it builds");
    let line = format!("a=1{}bx", " ".repeat(200_000));
    let mut out = Fields::new();
    let got = parser.parse(line.as_bytes(), &mut out);
    assert!(matches!(got, Ok(Parsed::Done)), "{got:?}");
    assert_eq!(out.len(), 1);
}

/// The writer joins with the literal `pair` and reads the record back with
/// the patterns, so it refuses a record they don't read.
#[test]
fn a_record_is_written_where_the_patterns_read_it_back() {
    let mut config = settings(Some(r";\s*"), Some(r"\s*=\s*"));
    config.pair = Some("; ".to_owned());
    let parser = Kv::from_config(&config).expect("it builds");
    let mut out = Vec::new();
    parser
        .write_into([("a", b"1".as_slice()), ("b", b"2".as_slice())], &mut out)
        .expect("it reads back");
    assert_eq!(out, b"a=1; b=2");
    let mut config = settings(Some(", (?=[^,=]+=)"), None);
    config.pair = Some(" ".to_owned());
    let parser = Kv::from_config(&config).expect("it builds");
    let mut out = Vec::new();
    let wrote = parser.write_into([("a", b"1".as_slice()), ("b", b"2".as_slice())], &mut out);
    assert!(matches!(wrote, Err(KvWriteError::Unreadable { .. })));
    assert_eq!(out.len(), 0);
}
