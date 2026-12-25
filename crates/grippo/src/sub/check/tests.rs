// Project:   grippo
// File:      crates/grippo/src/sub/check/tests.rs
// Purpose:   grippo's own fields pass the check, and broken parts fail it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Report, field};
use crate::sub::field::field::{Field, Scan};
use crate::sub::grok::grok::Library;

/// `[a-z]+` as it should be read, which the broken parts change.
fn letters(line: &[u8], at: usize) -> Scan {
    match line[at..]
        .iter()
        .take_while(|b| b.is_ascii_lowercase())
        .count()
    {
        0 => Scan::NoMatch,
        n => Scan::Match(at + n),
    }
}

fn rules(report: &Report) -> Vec<&str> {
    report
        .problems
        .iter()
        .filter_map(|p| p.lines().next())
        .collect()
}

/// With no line timed there is no speed to give.
#[test]
fn a_field_checked_on_no_lines_says_nothing_of_its_speed() {
    static WORDS: Field = Field::new("WORDS", "[a-z]+", letters);
    let report = super::field(&WORDS, &[] as &[&str]);
    assert!(
        !report.notes.iter().any(|n| n.contains("as fast as")),
        "{report}"
    );
}

/// Each broken part, a line for it, and the rule it has to break first.
#[test]
fn a_broken_field_fails_for_its_own_reason() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static BROKEN: [(Field, &str, &str); 12] = [
        (
            // It takes `Aa1234`, which no line holds.
            Field::new("LOOSE", "[A-Z]{2}[0-9]{4}", |h, at| match &h[at..] {
                [a, b, n @ ..]
                    if a.is_ascii_uppercase()
                        && b.is_ascii_alphabetic()
                        && n.iter().take_while(|n| n.is_ascii_digit()).count() >= 4 =>
                {
                    Scan::Match(at + 6)
                }
                _ => Scan::NoMatch,
            }),
            "on AB1234 now",
            "the scan and its regex disagree",
        ),
        (
            Field::new("SHORT", "[a-z]+[0-9]?", letters),
            "ab1 cd",
            "the scan and its regex disagree",
        ),
        (
            Field::new("PAST", "[a-z]+", |h, at| match letters(h, at) {
                Scan::Match(end) => Scan::Match(end + 1),
                scan => scan,
            }),
            "ab",
            "the scan ended before its start or past the line",
        ),
        (
            Field::new("HALF", "[a-z\u{e9}]+", |h, at| match letters(h, at) {
                Scan::Match(end) if h.get(end) == Some(&0xc3) => Scan::Match(end + 1),
                scan => scan,
            }),
            "caf\u{e9}",
            "the scan split a character",
        ),
        (
            Field::new("FICKLE", "[a-z]+", |h, at| {
                match CALLS.fetch_add(1, Ordering::Relaxed) % 5 {
                    4 => Scan::NoMatch,
                    _ => letters(h, at),
                }
            }),
            "ab cd",
            "the same call gave two answers",
        ),
        (
            Field::new("END", "[a-z]+", |h, at| {
                if h[at].is_ascii_lowercase() {
                    letters(h, at)
                } else {
                    Scan::NoMatch
                }
            }),
            "ab cd",
            "the scan panicked",
        ),
        (
            // Its fifth call is the speed pass's, which only the check's own catch covers.
            Field::new("TIMED", "[a-z]+", |h, at| {
                static TIMES: AtomicUsize = AtomicUsize::new(0);
                assert_ne!(TIMES.fetch_add(1, Ordering::Relaxed), 4);
                letters(h, at)
            }),
            "a",
            "the scan panicked",
        ),
        (
            Field::new("BACK", "[a-z]+", |h, at| match at.checked_sub(1) {
                Some(last) if h[last] == 0xff => Scan::Match(last),
                _ => letters(h, at),
            }),
            "ab cd",
            "the scan ended before its start or past the line",
        ),
        (
            Field::new("LAZY", "[a-z]+", |_, _| Scan::Defer),
            "ab cd",
            "it matched in none of your lines",
        ),
        (
            Field::new("BAD NAME}", "[a-z]+", letters),
            "ab cd",
            "no parser can be built with it",
        ),
        (
            Field::new("NOREGEX", "[a-z", letters),
            "ab cd",
            "its regex is broken",
        ),
        (
            // Wrong only on the lines the parsers are compared on.
            Field::new("KEYED", "[a-z]+", |h, at| match letters(h, at) {
                Scan::Match(end) if h.starts_with(b"key=") && end > at + 1 => Scan::Match(end - 1),
                scan => scan,
            }),
            "ab cd",
            "a parser with it disagrees",
        ),
    ];
    for (part, line, rule) in &BROKEN {
        let report = super::field(part, &[line]);
        println!("{report}\n");
        assert_eq!(rules(&report).first(), Some(rule), "{report}");
        if part.name == "BAD NAME}" {
            let none_ran = |n: &String| n == "no parser tried ran the scan";
            assert!(report.notes.iter().any(none_ran), "{report}");
        }
    }
}

/// Two answers that part past what prints are shown where they part.
#[test]
fn a_long_difference_prints_where_it_differs() {
    static TAIL: Field = Field::new("TAIL", "x[a-z]+", |h, at| match letters(h, at) {
        Scan::Match(end) if h[at] == b'x' && end > at + 1 => {
            let second = h.starts_with(b"key=") && at > 4;
            Scan::Match(end - usize::from(second))
        }
        _ => Scan::NoMatch,
    });
    let line = format!("x{}", "a".repeat(63));
    let report = super::field(&TAIL, &[&line]);
    assert_eq!(rules(&report), ["a parser with it disagrees"], "{report}");
    let shown = |label| {
        let mut lines = report.problems[0].lines();
        lines.find_map(|l| l.trim().strip_prefix(label))
    };
    let want = shown("expected").and_then(|w| w.rsplit_once(" from "));
    let got = shown("got").expect("the answer it got");
    let (want, _) = want.expect("the answer it expected");
    assert_ne!(want.trim(), got.trim(), "{report}");
}

/// A `%{` in a field's regex is a count of `%`, never a reference to a definition.
#[test]
fn a_field_that_counts_percent_signs_passes() {
    static BARE: Field = Field::new("PCT", "[0-9]%{2}", percents);
    static ESCAPED: Field = Field::new("PCT", r"[0-9]\%{2}", percents);
    // Here the backslash is escaped, so the `%{` after it is a count of `%`.
    static SLASHED: Field = Field::new("PCT", r"\\%{2}", |line, at| match &line[at..] {
        [b'\\', b'%', b'%', ..] => Scan::Match(at + 3),
        _ => Scan::NoMatch,
    });
    for part in [&BARE, &ESCAPED] {
        super::field(part, &["load 5%% now"]).require();
    }
    super::field(&SLASHED, &[r"load \%% now"]).require();
}

/// A named group keeps every parser off the scan, and the report says so.
#[test]
fn a_scan_no_parser_runs_is_noted() {
    static NAMED: Field = Field::new("NAMED", "(?<n>a)", |h, at| match h.get(at) {
        Some(b'a') => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    });
    let report = super::field(&NAMED, &["a"]);
    let none_ran = |n: &String| n == "no parser tried ran the scan";
    assert!(report.notes.iter().any(none_ran), "{report}");
}

fn percents(line: &[u8], at: usize) -> Scan {
    match &line[at..] {
        [digit, b'%', b'%', ..] if digit.is_ascii_digit() => Scan::Match(at + 3),
        _ => Scan::NoMatch,
    }
}

#[test]
fn work_that_grows_with_the_square_is_a_warning() {
    static SQUARE: Field = Field::new("SQUARE", "[a-z]+", |h, at| {
        let mut end = at;
        // It reads the match again from its start for each byte.
        while h[at..]
            .get(..=end - at)
            .is_some_and(|t| t.iter().all(u8::is_ascii_lowercase))
        {
            end += 1;
        }
        if end == at {
            Scan::NoMatch
        } else {
            Scan::Match(end)
        }
    });
    static STEADY: Field = Field::new("STEADY", "[a-z]+", letters);
    let square = |part: &'static Field| {
        // The long line takes a clock tick or more, so the speed is noted.
        let long = "ab ".repeat(2_000);
        let report = super::field(part, &["ab cd", "key=ab", &long]);
        println!("{report}\n");
        assert!(report.problems.is_empty(), "{report}");
        let speed = |n: &String| n.contains("as fast as its regex");
        assert!(report.notes.iter().any(speed), "{report}");
        report.notes.iter().any(|w| w.contains("length squared"))
    };
    assert!(square(&SQUARE));
    assert!(!square(&STEADY));
}

/// A report prints 120 bytes of a capture, and a longer one still compares.
#[test]
fn captures_that_differ_past_what_prints_disagree() {
    let grok = field::build(&Library::default(), "NOTSPACE", field::PLACES[0]).unwrap();
    let fields = |end| field::answer(&grok, format!("{}{end}", "a".repeat(200)).as_bytes());
    assert_ne!(fields("x"), fields("xy"));
    assert_ne!(fields("x"), fields("y"));
}

/// Where the end cuts a character short, whatever comes before it.
#[test]
fn a_cut_character_shows_after_a_broken_byte() {
    for (text, cut) in [
        (&b""[..], false),
        (b"a\xc3\xa9", false),
        (b"a\xc3", true),
        (b"\xffa\xc3", true),
        (b"\xff\xf0\x9f\x98", true),
        (b"\xff\xf0\x9f\x98\x80", false),
        (b"a\xff", false),
        (b"\x80\x80\x80\x80", false),
        (b"\xf0\x9f\x98\x80\x80", false),
        (b"\xe2\x82\xac\xe2\x82", true),
    ] {
        assert_eq!(field::cut_short(text), cut, "{}", text.escape_ascii());
    }
}

/// A place the regex gives up on isn't compared, and the report says so.
#[test]
fn a_place_the_regex_gives_up_on_is_a_note() {
    static NESTED: Field = Field::new("NESTED", "(?:a(?!b)|aa(?!b))+c", |h, at| {
        match h[at..].iter().take_while(|&&b| b == b'a').count() {
            n if n > 0 && h.get(at + n) == Some(&b'c') => Scan::Match(at + n + 1),
            _ => Scan::NoMatch,
        }
    });
    let report = super::field(&NESTED, &["aac"]);
    println!("{report}\n");
    let gave_up = |n: &String| n.starts_with("not compared, as the regex gave up on \"aaa");
    assert!(report.notes.iter().any(gave_up), "{report}");
}

#[test]
fn every_built_in_field_passes() {
    built_ins_pass(20);
}

#[test]
#[ignore = "slow: every record of the corpus, for `hyperi-ci run test --tier full`"]
fn every_built_in_field_passes_on_every_record() {
    built_ins_pass(usize::MAX);
}

/// Checks every built-in field over the lines its own tests read, random
/// strings of what fields hold and the first `each` records of each corpus
/// file. The records after those, and any past 1,000 bytes, are read at their
/// first 64 tokens. Only `UNIXPATH` leaves a place to the regex, and only past
/// ASCII.
fn built_ins_pass(each: usize) {
    use crate::sub::field::field::tests::{KNOWN, NON_UTF8_BASES, drawn};
    use grippo_testkit::corpus::{MANIFEST, for_each_record_of};
    let mut lines: Vec<Vec<u8>> = KNOWN.iter().map(|row| row.1.into()).collect();
    lines.extend(NON_UTF8_BASES.iter().map(|&line| line.into()));
    lines.extend(drawn(4000).into_iter().map(String::into_bytes));
    let made = lines.len();
    let files = MANIFEST.iter().flat_map(|s| &s.files);
    let tags: std::collections::BTreeSet<&str> = files
        .flat_map(|f| f.tags.iter().map(String::as_str))
        .collect();
    let tags: Vec<&str> = tags.into_iter().collect();
    let mut ended = 0;
    let (mut read, mut rest) = (std::collections::BTreeMap::new(), Vec::new());
    for_each_record_of(&tags, |r| {
        let file = (r.source.to_owned(), r.file.to_owned());
        let n: &mut usize = read.entry(file).or_default();
        *n += 1;
        let mut line = r.bytes.to_vec();
        // The check asks no regex about a line that ends inside a character.
        if field::cut_short(&line) {
            line.push(b'\n');
            ended += 1;
        }
        if *n <= each && r.bytes.len() <= 1000 {
            lines.push(line);
        } else {
            rest.push(line);
        }
    });
    let whole = lines.len() - made;
    println!("{ended} records given an end");
    println!(
        "{made} lines of our own, {whole} records at every place, {} at 64",
        rest.len()
    );
    assert!(lines.len() > 5000, "the corpus lost its lines");
    let (ascii, wide): (Vec<_>, Vec<_>) = lines.into_iter().partition(|line| line.is_ascii());
    let fields: Vec<_> = crate::sub::field::field::every().collect();
    std::thread::scope(|s| {
        for part in fields.chunks(fields.len().div_ceil(4)) {
            let (ascii, wide, rest) = (&ascii, &wide, &rest);
            s.spawn(move || {
                for f in part {
                    for line in ascii {
                        let defers = |at| (f.scan)(line, at) == Scan::Defer;
                        assert!(!(0..=line.len()).any(defers), "{} {line:?}", f.name);
                    }
                    let report = super::field(f, ascii);
                    report.require();
                    // Timed, so a warning to read and never a failure.
                    if report.notes.iter().any(|w| w.contains("length squared")) {
                        println!("{report}");
                    }
                    super::field(f, wide).require();
                    let regex = fancy_regex::Regex::new(f.regex).unwrap();
                    let mut report = Report::new(f.name);
                    for line in rest {
                        let token = |&at: &usize| at == 0 || line[at - 1] == b' ';
                        for at in (0..line.len()).filter(token).take(64) {
                            report.ask(f, &regex, line, at);
                        }
                    }
                    report.require();
                }
            });
        }
    });
}

#[cfg(feature = "expr-cel")]
mod functions {
    use super::rules;
    use crate::expr::CallError;
    use crate::sub::check::function;
    use crate::sub::core::Value;
    use std::sync::atomic::{AtomicI64, Ordering};

    type Answer = Result<Value<'static>, CallError>;

    fn ends(args: &[Value<'_>]) -> Answer {
        match args {
            [Value::Str(text), Value::Int(n)] => {
                let last = usize::try_from(*n)
                    .ok()
                    .and_then(|n| text.chars().rev().nth(n));
                last.map_or(Err(CallError::Range), |c| {
                    Ok(Value::Str(c.to_string().into()))
                })
            }
            _ => Err(CallError::Type),
        }
    }

    #[test]
    fn a_broken_function_fails_for_its_own_reason() {
        static CALLS: AtomicI64 = AtomicI64::new(0);
        let text = || Value::Str("db1.corp".into());
        let both: &[Value<'_>] = &[text(), Value::Int(1)];
        function("ends", ends, &[both]).require();
        // In place of cel's own, on what cel's takes.
        let size = |args: &[Value<'_>]| match args {
            [Value::Str(text)] => Ok(Value::Int(i64::try_from(text.len()).unwrap_or(i64::MAX))),
            _ => Err(CallError::Type),
        };
        function("size", size, &[&[text()]]).require();
        // CEL has no literal for an infinity.
        let most = |args: &[Value<'_>]| match args {
            [Value::Float(n)] => Ok(Value::Float(f64::INFINITY.copysign(*n))),
            _ => Err(CallError::Type),
        };
        for n in [1.5, -1.5, f64::INFINITY] {
            function("most", most, &[&[Value::Float(n)]]).require();
        }
        let broken: [(fn(&[Value<'_>]) -> Answer, &str); 7] = [
            (
                |args| match args {
                    [Value::Str(_) | Value::UInt(0)] => Ok(Value::Bool(true)),
                    _ => Err(CallError::Type),
                },
                "it took a call like no example",
            ),
            (
                |args| match args {
                    [Value::Str(_), ..] => Ok(Value::Bool(true)),
                    _ => Err(CallError::Type),
                },
                "it took a call like no example",
            ),
            (
                |args| Ok(Value::Bool(args[0] == Value::Null)),
                "it panicked",
            ),
            (
                |args| Ok(Value::Bool(args.first() == Some(&Value::Null))),
                "it took a call like no example",
            ),
            (
                |_| Ok(Value::Int(CALLS.fetch_add(1, Ordering::Relaxed))),
                "the same call gave two answers",
            ),
            (|_| Err(CallError::Failed), "it refused an example"),
            (
                |args| match args {
                    [Value::Str(_)] => Ok(Value::List("[1".into())),
                    _ => Err(CallError::Type),
                },
                "a filter with it disagrees",
            ),
        ];
        for (f, rule) in broken {
            let report = function("own", f, &[&[text()]]);
            println!("{report}\n");
            assert!(rules(&report).contains(&rule), "{report}");
        }
        assert_eq!(rules(&function("own", ends, &[])), ["you gave no example"]);
        assert_eq!(
            rules(&function("has", ends, &[both])),
            [
                "CEL can't call it by its name",
                "a filter with it disagrees"
            ]
        );
    }

    /// Examples CEL has to be handed otherwise than as they were given.
    #[test]
    fn an_example_cel_cannot_take_as_written_is_rewritten() {
        let nan = |args: &[Value<'_>]| match args {
            [Value::Float(n)] => Ok(Value::Bool(n.is_nan())),
            _ => Err(CallError::Type),
        };
        function("own", nan, &[&[Value::Float(f64::NAN)]]).require();
        let listed = |args: &[Value<'_>]| match args {
            [Value::List(_)] => Ok(Value::Bool(true)),
            _ => Err(CallError::Type),
        };
        let escaped = Value::List(r#"["a\/b", "\ud83d\ude00"]"#.into());
        function("own", listed, &[&[escaped]]).require();
        let large = Value::List("[18446744073709551615]".into());
        function("own", listed, &[&[large]]).require();
        // A filter keeps the first of two equal keys.
        let first = |args: &[Value<'_>]| match args {
            [Value::Map(text)] => Ok(Value::Bool(text.contains(":1"))),
            _ => Err(CallError::Type),
        };
        let twice = Value::Map(r#"{"a":1,"a":2}"#.into());
        function("own", first, &[&[twice]]).require();
    }

    #[test]
    fn a_panic_in_the_filter_is_reported() {
        // CEL hands a list over without the space it was given with.
        let spaced = |args: &[Value<'_>]| match args {
            [Value::List(text)] => {
                assert_ne!(&**text, "[1,2]");
                Ok(Value::Bool(true))
            }
            _ => Err(CallError::Type),
        };
        let report = function("own", spaced, &[&[Value::List("[1, 2]".into())]]);
        assert_eq!(rules(&report), ["a filter with it disagrees"], "{report}");
        assert!(report.problems[0].contains("it panicked"), "{report}");
    }
}
