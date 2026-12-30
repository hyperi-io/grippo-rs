// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/tests.rs
// Purpose:   Tests for the strmatch tier classifier and dispatcher
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Three layers:
//!
//! 1. **Classification** -- every pattern form lands in the expected tier.
//! 2. **Equivalence** -- Shape and Literal tier behaviour matches
//!    `regex::Regex` over random and adversarial haystacks.
//! 3. **Fall-through logging** -- the distinct WARN cap and per-pattern
//!    dedup behave as documented.

use super::*;

// ---------------------------------------------------------------------------
// 1. Classification -- every pattern form ends up in the expected tier
// ---------------------------------------------------------------------------

#[test]
fn byte_tier_contains_byte() {
    let m = StrMatcher::new("x").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    assert_eq!(m.reason(), "byte:contains");
    assert!(m.is_match(b"axc"));
    assert!(!m.is_match(b"abc"));
}

#[test]
fn byte_tier_byte_set_2() {
    let m = StrMatcher::new("[ab]").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    assert_eq!(m.reason(), "byte:set");
    assert!(m.is_match(b"...a..."));
    assert!(m.is_match(b"...b..."));
    assert!(!m.is_match(b"...c..."));
}

#[test]
fn byte_tier_byte_set_3() {
    let m = StrMatcher::new("[,\t|]").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    assert!(m.is_match(b"foo,bar"));
    assert!(m.is_match(b"foo\tbar"));
    assert!(m.is_match(b"foo|bar"));
    assert!(!m.is_match(b"foo;bar"));
}

#[test]
fn byte_tier_single_byte_anchored_start() {
    // /^/ -- single-byte anchored at start. Lands in Byte tier because
    // dispatch is `hay.first() == Some(b'/')`.
    let m = StrMatcher::new(r"^/").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    assert!(m.is_match(b"/api"));
    assert!(!m.is_match(b"api"));
}

/// A shape's reason names the tier it lands on, so a one-byte literal reads
/// `byte:` and a longer one `literal:`.
#[test]
fn a_shape_reason_is_prefixed_with_its_tier() {
    for (pattern, tier, reason) in [
        ("x", Tier::Byte, "byte:contains"),
        ("[ab]", Tier::Byte, "byte:set"),
        ("^/", Tier::Byte, "byte:starts-with"),
        ("/$", Tier::Byte, "byte:ends-with"),
        ("^/$", Tier::Byte, "byte:exact"),
        ("foo", Tier::Literal, "literal:contains"),
        ("^/api", Tier::Literal, "literal:starts-with"),
        (r"\.log$", Tier::Literal, "literal:ends-with"),
        ("^foo$", Tier::Literal, "literal:exact"),
        ("foo|bar", Tier::LiteralSet, "literal-only:alternation"),
        ("(?:a|bc){3}", Tier::LiteralSet, "literal-only:extracted"),
        ("(?:a|bc){1,3}", Tier::Regex, "unbounded-quantifier"),
        (r"\bfoo", Tier::Regex, "word-boundary"),
    ] {
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!((m.tier(), m.reason()), (tier, reason), "{pattern:?}");
    }
}

#[test]
fn literal_tier_multi_byte_unanchored() {
    let m = StrMatcher::new("foo").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    assert_eq!(m.reason(), "literal:contains");
    assert!(m.is_match(b"xfoox"));
    assert!(!m.is_match(b"xbarx"));
}

#[test]
fn literal_tier_starts_with_multi_byte() {
    let m = StrMatcher::new(r"^/api/v1/").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    assert_eq!(m.reason(), "literal:starts-with");
    assert!(m.is_match(b"/api/v1/orders"));
    assert!(!m.is_match(b"prefix/api/v1/orders"));
}

/// A start-anchored run of ASCII classes tests one byte a position. A
/// Unicode `\d` has the regex engine behind it, which matches the Arabic-Indic three.
#[test]
fn start_class_runs_test_each_byte() {
    let three = "\u{0663}7".as_bytes();
    let rows: &[(&str, Tier, &[u8], Option<(usize, usize)>)] = &[
        ("^[0-7]", Tier::Byte, b"5 rows", Some((0, 1))),
        ("^[0-7]", Tier::Byte, b"8 rows", None),
        ("^[0-7]", Tier::Byte, b"", None),
        (r"(?-u)^\d\d", Tier::Byte, b"42K", Some((0, 2))),
        (r"(?-u)^\d\d", Tier::Byte, b"4", None),
        (r"(?-u)^\d", Tier::Byte, three, None),
        (r"^\d", Tier::Regex, three, Some((0, 2))),
        ("^[A-Z]{2}-", Tier::Byte, b"AB-12", Some((0, 3))),
        ("^[A-Z]{2}-", Tier::Byte, b"Ab-12", None),
        ("^[A-Z]{2}-", Tier::Byte, b"xAB-12", None),
        ("(?i)^[a-c]x", Tier::Byte, b"BX", Some((0, 2))),
        ("^(?:a|b)c", Tier::Byte, b"bcx", Some((0, 2))),
        ("^[^a]", Tier::Regex, b"b", Some((0, 1))),
        ("^([0-7])", Tier::LiteralSet, b"5", Some((0, 1))),
        ("^[0-7]$", Tier::LiteralSet, b"5", Some((0, 1))),
        (
            "^[0-7]{17}",
            Tier::Byte,
            b"01234567012345670",
            Some((0, 17)),
        ),
    ];
    for &(pattern, tier, hay, want) in rows {
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!(m.tier(), tier, "{pattern}");
        let found = m.find(hay).map(|f| (f.start, f.end));
        assert_eq!(found, want, "{pattern} on {hay:?}");
        assert_eq!(m.is_match(hay), want.is_some(), "{pattern} on {hay:?}");
        assert_eq!(
            m.find_iter(hay).count(),
            usize::from(want.is_some()),
            "{pattern}"
        );
        let reason = match pattern {
            r"^\d" | "^[^a]" | "^[0-7]{17}" => "byte:chain",
            _ if tier == Tier::Byte => "byte:start-classes",
            _ => continue,
        };
        assert_eq!(m.reason(), reason, "{pattern}");
    }
}

#[test]
fn literal_tier_ends_with_multi_byte() {
    let m = StrMatcher::new(r"\.log$").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    assert_eq!(m.reason(), "literal:ends-with");
    assert!(m.is_match(b"server.log"));
    assert!(!m.is_match(b"server.log.gz"));
}

/// `ShapeOp::EndsWith` must build its `Match` lazily. An eager
/// `then_some(Match { start: hay.len() - lit.len(), .. })` underflows when the
/// haystack is shorter than the literal -- a panic in debug, a garbage offset
/// in release.
#[test]
fn ends_with_does_not_panic_on_short_haystack() {
    let m = StrMatcher::new(r"\.log$").unwrap();
    // Literal is `.log` (4 bytes). Haystacks shorter than 4 bytes would
    // underflow `hay.len() - lit.len()`.
    assert!(!m.is_match(b""));
    assert!(!m.is_match(b"a"));
    assert!(!m.is_match(b"ab"));
    assert!(!m.is_match(b"abc"));
    // Exact length boundary: literal == haystack, ends_with true, no underflow
    assert!(m.is_match(b".log"));
    assert!(m.is_match(b"x.log"));
}

#[test]
fn ends_with_find_does_not_panic_on_short_haystack() {
    let m = StrMatcher::new(r"\.log$").unwrap();
    // find() also goes through the same plan path -- must not panic
    assert!(m.find(b"").is_none());
    assert!(m.find(b"ab").is_none());
    assert_eq!(m.find(b".log").map(|h| h.start), Some(0));
}

#[test]
fn literal_tier_exact_match_multi_byte() {
    let m = StrMatcher::new(r"^foo$").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    assert_eq!(m.reason(), "literal:exact");
    assert!(m.is_match(b"foo"));
    assert!(!m.is_match(b"foobar"));
    assert!(!m.is_match(b"barfoo"));
}

#[test]
fn literal_set_tier_alternation() {
    let m = StrMatcher::new("AKIA|ghp_|sk_live_").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    assert!(m.is_match(b"... AKIA1234 ..."));
    assert!(m.is_match(b"github token: ghp_abcdef"));
    assert!(m.is_match(b"sk_live_yes"));
    assert!(!m.is_match(b"nothing here"));
}

#[test]
fn literal_set_tier_alternation_anchored() {
    let m = StrMatcher::new(r"^(?:foo|bar|baz)").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    assert!(m.is_match(b"foo123"));
    assert!(m.is_match(b"baz9"));
    assert!(!m.is_match(b"123foo"));
}

/// A set anchored at the end matches only at the end, where an unanchored
/// search would stop at an earlier literal. It keeps the longest literal
/// there, which starts leftmost.
#[test]
fn literal_set_at_end_finds_later_match() {
    // Anchored-end alternation: `(?:foo|bar|baz)$`
    let m = StrMatcher::new(r"(?:foo|bar|baz)$").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    // Haystack contains a leftmost `foo` at position 0 (not at end)
    // AND a `bar` at the end. A leftmost-only search reports no match here,
    // and walking find_iter finds the anchored one.
    assert!(m.is_match(b"foo_bar"));
    // Two unanchored hits at the start, none at end -> no match
    assert!(!m.is_match(b"foo_bar_baz_x"));
    // Single hit, at end -> match
    assert!(m.is_match(b"x_baz"));

    let long = "y".repeat(70);
    // Inline `(?i)` turns each letter into a class, which no literal set holds 70 of.
    let pattern = format!("(?:a|ab|{long})$");
    let m = StrMatcher::builder()
        .ascii_case_insensitive(true)
        .build(&pattern)
        .unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    let span = |hay: &str, from: usize| {
        m.try_find_from(hay.as_bytes(), from)
            .unwrap()
            .map(|f| (f.start, f.end))
    };
    assert_eq!(span("xab", 0), Some((1, 3)));
    assert_eq!(span("xAB", 1), Some((1, 3)));
    assert_eq!(span("xab", 2), None);
    assert_eq!(span("xab", 4), None);
    assert_eq!(span("xa", 0), Some((1, 2)));
    assert_eq!(span("abc", 0), None);
    assert_eq!(span(&format!("x{}", long.to_uppercase()), 0), Some((1, 71)));
    assert_eq!(span("", 0), None);
}

#[test]
fn literal_set_exact_finds_full_haystack_match() {
    // Exact-match alternation: `^(?:foo|bar|baz)$`
    let m = StrMatcher::new(r"^(?:foo|bar|baz)$").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    // Each pattern matches exactly
    assert!(m.is_match(b"foo"));
    assert!(m.is_match(b"bar"));
    assert!(m.is_match(b"baz"));
    // Partial overlap doesn't satisfy exact
    assert!(!m.is_match(b"foobar"));
    assert!(!m.is_match(b"x_foo"));
    assert!(!m.is_match(b"foo_x"));

    // A literal that prefixes another still matches the whole haystack.
    let m = StrMatcher::new(r"(?i)^(?:a|ab)$").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    for (hay, want) in [
        ("ab", Some((0, 2))),
        ("A", Some((0, 1))),
        ("abc", None),
        ("", None),
    ] {
        assert_eq!(
            m.find(hay.as_bytes()).map(|f| (f.start, f.end)),
            want,
            "{hay}"
        );
    }
    assert_eq!(m.try_find_from(b"ab", 1).unwrap(), None);
}

/// The scan an end-anchored literal set ran on before the regex engine took
/// its search: the longest literal `hay` ends with, starting at `from` or
/// later, and for `exact` the literal that is all of `hay`.
fn literal_set_end_scan(
    literals: &[&str],
    case_insensitive: bool,
    exact: bool,
    hay: &[u8],
    from: usize,
) -> Option<(usize, usize)> {
    let room = hay.len().checked_sub(from)?;
    let longest = literals
        .iter()
        .map(|l| l.as_bytes())
        .filter(|l| {
            if exact {
                l.len() == hay.len() && from == 0
            } else {
                l.len() <= room
            }
        })
        .filter(|l| {
            let tail = &hay[hay.len() - l.len()..];
            if case_insensitive {
                tail.eq_ignore_ascii_case(l)
            } else {
                tail == *l
            }
        })
        .map(<[u8]>::len)
        .max()?;
    Some((hay.len() - longest, hay.len()))
}

/// Where `dialect`'s `$` also holds: before the line terminator `hay` ends
/// with, any of Java's, or Python's and PCRE's `\n`.
fn final_terminator_start(dialect: Dialect, hay: &[u8]) -> Option<usize> {
    let terminators: &[&[u8]] = match dialect {
        Dialect::Java => &[b"\r\n", b"\xC2\x85", b"\n", b"\r"],
        Dialect::Python | Dialect::Pcre => &[b"\n"],
        _ => &[],
    };
    terminators
        .iter()
        .find(|t| hay.ends_with(t))
        .map(|t| hay.len() - t.len())
}

/// A literal set anchored at the end finds what the old scan found, in every
/// dialect strmatch reads, at every start and with every line terminator a
/// haystack can end in. Java's, Python's and PCRE's `$` also hold before a final
/// terminator, and the leftmost of the two places wins.
#[test]
fn literal_set_at_end_matches_the_scan_in_every_dialect() {
    let sets: [(&str, &[&str], bool, bool); 8] = [
        (r"(?:foo|bar|baz)$", &["foo", "bar", "baz"], false, false),
        (r"(?:a|ab|abc)$", &["a", "ab", "abc"], false, false),
        (r"(?:\.gz|log|=)$", &[".gz", "log", "="], true, false),
        (
            r"\.(jpg|jpeg|png)$",
            &[".jpg", ".jpeg", ".png"],
            false,
            false,
        ),
        (r"(?:0|10|100)$", &["0", "10", "100"], false, false),
        (r"^(?:foo|bar)$", &["foo", "bar"], false, true),
        (r"^(GET|POST|HEAD)$", &["GET", "POST", "HEAD"], false, true),
        (r"^(?:a|ab)$", &["a", "ab"], true, true),
    ];
    let bases = [
        "",
        "foo",
        "x_foo",
        "foo_bar",
        "a",
        "ab",
        "xab",
        "AB",
        "abc",
        "img.jpeg",
        "a.jpg.png",
        "100",
        "1100",
        "GET",
        "GETS",
        "x=",
        "a.LOG",
        "f.GZ",
        "bar",
    ];
    let ends = ["", "\n", "\r\n", "\r", "\u{85}"];
    let dialects = [
        Dialect::Rust,
        Dialect::Java,
        Dialect::JavaScript,
        Dialect::Python,
        Dialect::Pcre,
    ];
    let mut checked = 0_usize;
    for dialect in dialects {
        for (pattern, literals, case_insensitive, exact) in sets {
            let m = StrMatcher::builder()
                .dialect(dialect)
                .ascii_case_insensitive(case_insensitive)
                .build(pattern)
                .unwrap();
            if m.tier() != Tier::LiteralSet {
                assert_ne!(dialect, Dialect::Rust, "{pattern} is a literal set");
                continue;
            }
            for base in bases {
                for end in ends {
                    let hay = format!("{base}{end}");
                    let hay = hay.as_bytes();
                    for from in 0..=hay.len() + 1 {
                        let scan = |h: &[u8]| {
                            literal_set_end_scan(literals, case_insensitive, exact, h, from)
                        };
                        let at_end = scan(hay);
                        let want =
                            final_terminator_start(dialect, hay).map_or(at_end, |t| {
                                match (scan(&hay[..t]), at_end) {
                                    (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
                                    (a, b) => a.or(b),
                                }
                            });
                        let got = m
                            .try_find_from(hay, from)
                            .unwrap()
                            .map(|f| (f.start, f.end));
                        assert_eq!(got, want, "{dialect:?} {pattern} {hay:?} from {from}");
                        if from == 0 {
                            assert_eq!(m.is_match(hay), want.is_some(), "{dialect:?} {pattern}");
                            let all: Vec<(usize, usize)> =
                                m.find_iter(hay).map(|f| (f.start, f.end)).collect();
                            assert_eq!(all, want.into_iter().collect::<Vec<_>>(), "{pattern}");
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 10_000, "{checked}");
}

#[test]
fn meta_word_boundary() {
    let m = StrMatcher::new(r"\bfoo\b").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    assert_eq!(m.reason(), "word-boundary");
    assert!(m.is_match(b"this foo here"));
    assert!(!m.is_match(b"unfooed"));
}

#[test]
fn meta_unbounded_quantifier() {
    let m = StrMatcher::new(r"\w+@\w+\b").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    assert_eq!(m.reason(), "unbounded-quantifier");
    assert!(m.is_match(b"user@host"));
}

#[test]
fn meta_lookahead_rejected_at_parse() {
    // regex_syntax doesn't support lookahead by default -- this should
    // surface as BuildError::Syntax, not a tier classification.
    let err = StrMatcher::new(r"foo(?=bar)").unwrap_err();
    match err {
        BuildError::Syntax { .. } => {}
        other => panic!("expected Syntax error, got {other:?}"),
    }
}

/// The parser accepts a pattern the compiler then refuses as too large, and
/// that refusal is an error to report, not a panic.
#[test]
fn a_pattern_too_large_to_compile_is_an_error() {
    let err = StrMatcher::new(r"\w{5000}").unwrap_err();
    let BuildError::Compile { hint, .. } = &err else {
        panic!("expected Compile, got {err:?}");
    };
    assert_ne!(*hint, "");
    assert_eq!(err.to_string().lines().count(), 1, "{err}");
    assert!(err.to_string().ends_with(hint), "{err}");
}

#[test]
fn empty_pattern_is_error() {
    let err = StrMatcher::new("").unwrap_err();
    assert!(matches!(err, BuildError::Empty));
    // One line that says what to do.
    let msg = err.to_string();
    assert!(msg.contains("pass a non-empty literal"), "{msg}");
    assert_eq!(msg.lines().count(), 1, "{msg}");
    assert!(!msg.starts_with("strmatch"), "{msg}");
}

// ---------------------------------------------------------------------------
// 2. Equivalence -- Shape / Literal tiers behave the same as `regex`
// ---------------------------------------------------------------------------

mod equivalence {
    use super::*;

    /// Compare `strmatch::is_match` against `regex::is_match` for every
    /// haystack in `cases`. Any divergence is a classification bug.
    fn assert_equivalent(pattern: &str, cases: &[&[u8]]) {
        let m = StrMatcher::new(pattern).unwrap();
        let r = regex::bytes::Regex::new(pattern).unwrap();
        for hay in cases {
            assert_eq!(
                m.is_match(hay),
                r.is_match(hay),
                "divergence on pattern {pattern:?} haystack {hay:?} \
                 (strmatch tier: {})",
                m.tier()
            );
        }
    }

    #[test]
    fn shape_patterns_match_regex() {
        let cases: &[&[u8]] = &[
            b"",
            b"a",
            b"foo",
            b"barfoo",
            b"foobar",
            b"this is foo here",
            b"FOO",
            b"\xff\xfe\xfd",
            b"/api/v1/foo",
        ];

        for pattern in [
            "x",
            "[ab]",
            "[,\t|]",
            "foo",
            r"^/api/v1/",
            r"\.log$",
            r"^foo$",
        ] {
            assert_equivalent(pattern, cases);
        }
    }

    #[test]
    fn literal_alternation_matches_regex() {
        let cases: &[&[u8]] = &[
            b"",
            b"foo",
            b"bar",
            b"baz",
            b"barbaz",
            b"foobar",
            b"qux",
            b"nothing here",
            b"AKIA1234",
            b"ghp_abc",
        ];
        for pattern in ["foo|bar|baz", "AKIA|ghp_|sk_live_", "^(?:foo|bar|baz)"] {
            assert_equivalent(pattern, cases);
        }
    }

    #[test]
    fn meta_patterns_match_regex() {
        // Even the fall-through tier must agree with regex -- this
        // catches accidental engine differences.
        let cases: &[&[u8]] = &[
            b"",
            b"foo",
            b"user@host.example",
            b"a@b",
            b"nothing here",
            b"the foo wins",
            b"unfooed and unhappy",
        ];
        for pattern in [r"\w+@\w+\b", r"\bfoo\b"] {
            crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
            assert_equivalent(pattern, cases);
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Fall-through logging -- dedup, cap, force-warn
// ---------------------------------------------------------------------------

mod antispam {
    use super::*;

    /// The global dedup state is per process, so this relies on nextest's
    /// process-per-test isolation.
    #[cfg(feature = "tracing")]
    #[test]
    fn fallback_counts_each_distinct_pattern_once() {
        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        let _m1 = StrMatcher::new(r"\bfoo\b").unwrap();
        let _m2 = StrMatcher::new(r"\bfoo\b").unwrap();
        assert_eq!(super::super::warn::distinct_for_tests(), 1);
        let _m3 = StrMatcher::new(r"\bbar\b").unwrap();
        assert_eq!(super::super::warn::distinct_for_tests(), 2);
        let _forced = StrMatcher::builder()
            .min_tier(Tier::LiteralSet)
            .on_below_min(OnBelowMin::Warn)
            .build(r"\bbaz\b")
            .unwrap();
        assert_eq!(
            super::super::warn::distinct_for_tests(),
            2,
            "force never counts"
        );
    }

    /// Past the cap no pattern is kept, however many distinct ones fall
    /// through.
    #[cfg(feature = "tracing")]
    #[test]
    fn fallback_remembers_no_pattern_past_the_cap() {
        use super::super::warn::{WARN_CAP, distinct_for_tests};

        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        for n in 0..WARN_CAP * 5 {
            StrMatcher::new(&format!(r"\bword{n}\b")).unwrap();
        }
        assert_eq!(distinct_for_tests(), WARN_CAP + 1);
        let forced = StrMatcher::builder()
            .min_tier(Tier::LiteralSet)
            .on_below_min(OnBelowMin::Warn)
            .build(r"\bforced\b")
            .unwrap();
        assert_eq!(forced.tier(), Tier::Regex);
        assert_eq!(distinct_for_tests(), WARN_CAP + 1, "force keeps nothing");
    }

    /// Patterns built on many threads at once still stop at the cap.
    #[cfg(feature = "tracing")]
    #[test]
    fn fallback_holds_the_cap_when_threads_build_together() {
        use super::super::warn::{WARN_CAP, distinct_for_tests};

        const THREADS: usize = 16;
        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        let start = std::sync::Barrier::new(THREADS);
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for n in 0..WARN_CAP * 4 {
                        StrMatcher::new(&format!(r"\bt{thread}w{n}\b")).unwrap();
                    }
                });
            }
        });
        assert_eq!(distinct_for_tests(), WARN_CAP + 1);
    }

    #[test]
    fn tier_too_low_reject_returns_structured_error() {
        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        let err = StrMatcher::builder()
            .min_tier(Tier::LiteralSet)
            .on_below_min(OnBelowMin::Reject)
            .build(r"\bfoo\b")
            .unwrap_err();
        match err {
            BuildError::TierTooLow {
                wanted,
                got,
                reason,
                hint,
                ..
            } => {
                assert_eq!(wanted, Tier::LiteralSet);
                assert_eq!(got, Tier::Regex);
                assert_eq!(reason, "word-boundary");
                assert_ne!(hint, "");
            }
            other => panic!("expected TierTooLow, got {other:?}"),
        }
    }

    #[test]
    fn tier_too_low_warn_still_builds() {
        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        let m = StrMatcher::builder()
            .min_tier(Tier::LiteralSet)
            .on_below_min(OnBelowMin::Warn)
            .build(r"\bfoo\b")
            .unwrap();
        assert_eq!(m.tier(), Tier::Regex);
        assert!(m.is_match(b"a foo b"));
    }

    #[test]
    fn tier_too_low_allow_is_silent_by_default() {
        crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
        let m = StrMatcher::builder()
            .min_tier(Tier::LiteralSet)
            .on_below_min(OnBelowMin::Allow)
            .build(r"\bfoo\b")
            .unwrap();
        assert_eq!(m.tier(), Tier::Regex);
        // OnBelowMin::Allow + Regex tier: still logs the fall-through WARN
        // at most once for the pattern, as the dedup test above checks.
    }
}

// ---------------------------------------------------------------------------
// 4. Set construction + tier counts
// ---------------------------------------------------------------------------

#[test]
fn set_tier_counts_match_per_pattern_classification() {
    crate::sub::strmatch::strmatch::reset_warn_state_for_tests();
    let set = StrMatcherSet::new([
        r"^/api/",  // Literal (multi-byte starts_with)
        r"^/v2/",   // Literal (multi-byte starts_with)
        r"foo|bar", // LiteralSet (AC alternation)
        r"\bfoo\b", // Regex (word boundary)
    ])
    .unwrap();
    let counts = set.tier_counts();
    assert_eq!(
        (
            counts[Tier::Literal],
            counts[Tier::LiteralSet],
            counts[Tier::Regex]
        ),
        (2, 1, 1)
    );
    assert_eq!(counts.total(), 4);
    assert_eq!(set.len(), 4);
    assert!(!set.is_empty());
}

#[test]
fn set_earliest_match_returns_lowest_start() {
    let set = StrMatcherSet::new(["bar", "foo"]).unwrap();
    let m = set.find(b"baz foo bar quux").unwrap();
    // "bar" appears later (at offset 8) but "foo" appears at offset 4.
    assert_eq!(m.start, 4);
    assert_eq!(m.end, 7);
    assert_eq!(m.index, 1); // "foo" was second in input
}

/// A pattern in a set ends its match where [`StrMatcher`] ends it, alone or
/// beside other patterns, the merged literals included.
#[test]
fn a_set_pattern_ends_where_its_own_matcher_does() {
    for (patterns, hay) in [
        (&["a|ab"][..], "ab"),
        (&["ab|a"], "ab"),
        (&["a|ab"], "xab ab"),
        (&["a|ab", "zz"], "xab ab zz"),
        (&["a|ab", r"\d+"], "ab 12"),
    ] {
        let set = StrMatcherSet::new(patterns).unwrap();
        let mut ours: Vec<(usize, usize, usize)> = Vec::new();
        for (index, pattern) in patterns.iter().enumerate() {
            let one = StrMatcher::new(pattern).unwrap();
            ours.extend(
                one.find_iter(hay.as_bytes())
                    .map(|m| (m.start, index, m.end)),
            );
        }
        ours.sort_unstable();
        let got: Vec<(usize, usize, usize)> = set
            .find_iter(hay.as_bytes())
            .map(|m| (m.start, m.index, m.end))
            .collect();
        assert_eq!(got, ours, "{patterns:?} on {hay:?}");
        let first = set.find(hay.as_bytes()).map(|m| (m.start, m.index, m.end));
        assert_eq!(first, ours.first().copied(), "{patterns:?} on {hay:?}");
    }
}

#[test]
fn set_is_match_short_circuits_on_first_hit() {
    let set = StrMatcherSet::new(["impossible", "foo"]).unwrap();
    assert!(set.is_match(b"contains foo"));
}

/// A pattern with no literal to open or close it and one in the middle is read as one meta may
/// search by that literal, any other is not, and `is_match` answers as `find` does on all of them.
#[test]
fn is_match_takes_an_earliest_search_only_for_a_pattern_with_an_inner_literal() {
    let inner = [
        r"\d{1,3}(?:\.\d{1,3}){3}\b",
        r"\w+=\w+\b",
        r"(\w+=\w+\b)",
        r"((?P<quad>\d{1,3}(?:\.\d{1,3}){3}\b))",
    ];
    let others = [
        r"\w+@\w+\b\.com",
        r"[a-z]+/\d+\b HTTP",
        r"\w+\b\.gif",
        r"\d+\b$",
        r"GET /\w+\b HTTP",
        r"(?i)select\b.+\bfrom",
        r"^\S+ \S+ \S+ \[\d\d/\w{3}/\d{4}\b",
        r"\d{3} \d+$",
        r"\.\w+\b HTTP/1\.0",
        r"/images/\w+\b\.gif HTTP/\d\.\d",
        r"\b\d+",
        r"user=\w+ action=(login|logout)",
    ];
    let hays = [
        "",
        "199.72.81.55 - - [01/Jul/1995:00:00:01 -0400] \"GET /a.gif HTTP/1.0\" 200 6245",
        "unicomp6.unicomp.net - - [01/Jul/1995:00:00:06 -0400] \"GET /b HTTP/1.0\" 304 0",
        "1.2.3",
        "a=b",
        "x@y.com user=bob action=login",
        "select 1 from t 12 34",
    ];
    for (pattern, expected) in inner
        .iter()
        .map(|p| (p, true))
        .chain(others.iter().map(|p| (p, false)))
    {
        let m = StrMatcher::new(pattern).unwrap();
        let Plan::Meta(regex) = &m.plan else {
            panic!("{pattern:?} isn't on the Regex tier");
        };
        assert_eq!(regex.is_by_inner(), expected, "{pattern:?}");
        for hay in hays {
            assert_eq!(
                m.is_match(hay.as_bytes()),
                m.find(hay.as_bytes()).is_some(),
                "{pattern:?} on {hay:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Case-insensitive
// ---------------------------------------------------------------------------

#[test]
fn ascii_case_insensitive_single_literal() {
    let m = StrMatcher::builder()
        .ascii_case_insensitive(true)
        .build("foo")
        .unwrap();
    // Case-insensitive forces an AC-backed plan even for a single
    // literal -- the Byte/Literal tiers' memchr/memmem can't fold case.
    // So tier is LiteralSet (AC with ascii_case_insensitive flag).
    assert_eq!(m.tier(), Tier::LiteralSet);
    assert!(m.is_match(b"FOO"));
    assert!(m.is_match(b"Foo"));
    assert!(m.is_match(b"foo"));
    assert!(!m.is_match(b"bar"));
}

#[test]
fn ascii_case_insensitive_alternation() {
    let m = StrMatcher::builder()
        .ascii_case_insensitive(true)
        .build("AKIA|GHP_")
        .unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    assert!(m.is_match(b"akia1234"));
    assert!(m.is_match(b"ghp_abc"));
    assert!(m.is_match(b"AKIA1234"));
}

/// A property written `name!=value` folds as its `\P` form does. The fold comes
/// first and what a class leaves out after.
#[test]
fn ascii_case_insensitive_folds_before_a_class_leaves_out() {
    for pattern in [
        r"\P{Ll}",
        r"\p{gc!=Ll}",
        r"[\p{gc!=Ll}]",
        r"\P{gc!=Lu}",
        "[ab--A]",
        "[[ab--A]1]",
        "[ab&&[^A]]",
        r"[ab&&[^\x41]-]",
        "[aA~~a]",
        "^(?:[ab--A]|-)$",
        "([ab--A])",
    ] {
        let m = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build(pattern)
            .unwrap();
        let re = regex::bytes::Regex::new(&format!("(?i){pattern}")).unwrap();
        for hay in [&b"a"[..], b"A", b"b", b"B", b"1", b"-"] {
            assert_eq!(m.is_match(hay), re.is_match(hay), "{pattern} on {hay:?}");
        }
    }
}

/// Folded literals and sets, by the option and inline, find what the regex
/// crate's ASCII fold finds: a near miss, overlapping starts, a hit at the
/// end, one literal starting another, and every haystack length to 40.
#[test]
fn folded_literal_sets_agree_with_the_regex_crate() {
    let patterns = [
        "secret",
        "password",
        "abc",
        "ab",
        "ab|abc",
        "abc|ab",
        "ghp_1x",
        "secret|token",
        "fail|failed",
        "failed|fail",
    ];
    let mut hays: Vec<Vec<u8>> = [
        "secrXt secret",
        "ssecret",
        "secsecret",
        "xx SECRET",
        "SeCrEt",
        "pa55word PASSword",
        "xABC aBd ab",
        "GHP_1X ghp_1",
        "Token SECRE secreT",
        "FAILED fail FaIlEd",
    ]
    .iter()
    .map(|h| h.as_bytes().to_vec())
    .collect();
    let cycle = b"aBcSeCrEt_x1ToKeNgHp_1X";
    hays.extend((0..=40).map(|n| cycle.iter().copied().cycle().take(n).collect::<Vec<u8>>()));
    for pattern in patterns {
        let re = regex::bytes::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap();
        let option = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build(pattern)
            .unwrap();
        let inline = StrMatcher::new(&format!("(?i-u:{pattern})")).unwrap();
        for m in [&option, &inline] {
            assert_eq!(m.tier(), Tier::LiteralSet, "{}", m.pattern());
            for hay in &hays {
                let want: Vec<(usize, usize)> =
                    re.find_iter(hay).map(|g| (g.start(), g.end())).collect();
                let got: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
                assert_eq!(
                    got,
                    want,
                    "{} on {:?}",
                    m.pattern(),
                    String::from_utf8_lossy(hay)
                );
                assert_eq!(m.is_match(hay), !want.is_empty(), "{}", m.pattern());
            }
        }
    }
}

/// A set whose later literal starts with an earlier one keeps the
/// `LiteralSet` tier and finds what the regex crate finds, in both orders and
/// with each literal captured.
#[test]
fn dominated_literals_agree_with_the_regex_crate() {
    let patterns = [
        "fail|failed",
        "failed|fail",
        "(fail)|(failed)",
        "(?P<short>fail)|(?P<long>failed)",
        "ab|abc|b",
    ];
    let hays: [&[u8]; 6] = [
        b"Failed password, fail, failed again",
        b"failfailed",
        b"fai",
        b"",
        b"xabcab b",
        b"FAILED",
    ];
    for pattern in patterns {
        let re = regex::bytes::Regex::new(pattern).unwrap();
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!(m.tier(), Tier::LiteralSet, "{pattern}");
        for hay in hays {
            let want: Vec<(usize, usize)> =
                re.find_iter(hay).map(|g| (g.start(), g.end())).collect();
            let got: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
            assert_eq!(got, want, "{pattern} on {:?}", String::from_utf8_lossy(hay));
            let groups = |len: usize, get: &dyn Fn(usize) -> Option<(usize, usize)>| {
                (0..len).map(get).collect::<Vec<_>>()
            };
            let ours = m
                .captures(hay)
                .map(|c| groups(re.captures_len(), &|i| c.get(i).map(|g| (g.start, g.end))));
            let theirs = re.captures(hay).map(|c| {
                groups(re.captures_len(), &|i| {
                    c.get(i).map(|g| (g.start(), g.end()))
                })
            });
            assert_eq!(
                ours,
                theirs,
                "{pattern} groups on {:?}",
                String::from_utf8_lossy(hay)
            );
        }
    }
    let rows: [(&[&str], bool, &[&str]); 5] = [
        (&["fail", "failed"], false, &["fail"]),
        (&["failed", "fail"], false, &["failed", "fail"]),
        (&["Fail", "FAILED"], true, &["Fail"]),
        (&["Fail", "FAILED"], false, &["Fail", "FAILED"]),
        (&["ab", "abc", "b", "bc"], false, &["ab", "b"]),
    ];
    for (literals, fold, kept) in rows {
        let want: Vec<&[u8]> = kept.iter().map(|k| k.as_bytes()).collect();
        assert_eq!(scan::undominated(literals, fold), want, "{literals:?}");
    }
}

/// (literals, fold, rule, haystack, first match)
type ScanRow = (
    &'static [&'static str],
    bool,
    scan::Rule,
    &'static str,
    Option<(usize, usize)>,
);

/// The rows [`literal_scan_takes_the_first_rule_that_holds`] checks.
fn literal_scan_rows() -> &'static [ScanRow] {
    use scan::Rule;
    &[
        (
            &["secret"],
            false,
            Rule::One,
            "a SECRET secret",
            Some((9, 15)),
        ),
        (
            &["secret"],
            true,
            Rule::Window,
            "a SECRET secret",
            Some((2, 8)),
        ),
        // A window hit the literal doesn't verify, then overlapping windows.
        (
            &["secret"],
            true,
            Rule::Window,
            "secrXt ssecsecret",
            Some((11, 17)),
        ),
        // `password` has a rare byte, `secret` doesn't.
        (
            &["password"],
            true,
            Rule::Rare,
            "a PassWord password",
            Some((2, 10)),
        ),
        (
            &["password"],
            true,
            Rule::Rare,
            "paXsword password",
            Some((9, 17)),
        ),
        (
            &["and ", "or "],
            true,
            Rule::Window,
            "x OR and ",
            Some((2, 5)),
        ),
        (&["abc", "abcd"], true, Rule::Window, "xABCD", Some((1, 4))),
        (&["abcd", "abc"], true, Rule::Window, "xABCD", Some((1, 5))),
        (
            &["fail", "failed"],
            true,
            Rule::Window,
            "FAILED",
            Some((0, 4)),
        ),
        (
            &["failed", "fail"],
            true,
            Rule::Window,
            "FAILED",
            Some((0, 6)),
        ),
        (&["id_1", "ok"], true, Rule::Folded, "ID_1", Some((0, 4))),
        (
            &[
                "one", "two", "six", "ten", "red", "tan", "map", "cab", "con",
            ],
            true,
            Rule::Folded,
            "a CONtroller",
            Some((2, 5)),
        ),
        (&["ab", "abc"], true, Rule::Folded, "xABC", Some((1, 3))),
        (&["abc", "ab"], true, Rule::Folded, "xABC", Some((1, 4))),
        (&["a", ""], false, Rule::Exact, "ba", Some((0, 0))),
        (
            &["bundle", "controller"],
            false,
            Rule::Whole,
            "a controller_ x",
            Some((2, 12)),
        ),
        // One literal starts another, in both orders: the first listed wins.
        (
            &["con", "controller"],
            false,
            Rule::Whole,
            "controller",
            Some((0, 3)),
        ),
        (
            &["controller", "con"],
            false,
            Rule::Whole,
            "controller",
            Some((0, 10)),
        ),
        (&["ab", "abc"], false, Rule::Whole, "xabc", Some((1, 3))),
        (&["abc", "ab"], false, Rule::Whole, "xabc", Some((1, 4))),
        (&["ab", "a"], false, Rule::Exact, "ab", Some((0, 2))),
    ]
}

/// Rule 0 takes up to 64 exact literals and aho-corasick the rest, and both
/// find what the regex crate finds over a real sshd log.
#[test]
fn rule_0_takes_up_to_64_literals() {
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, words};
    use scan::{LiteralScan, Rule, rule};
    let log = file_bytes("own-syslog", "3164/sshd.log");
    let hay = &log[..log.len().min(64 * 1024)];
    for (n, want) in [
        (17, Rule::Whole),
        (32, Rule::Whole),
        (64, Rule::Whole),
        (65, Rule::Exact),
    ] {
        let literals = words(&log, n);
        assert_eq!(literals.len(), n);
        assert_eq!(rule(&literals, false), want, "{n}");
        let scan = LiteralScan::new(&literals, false).unwrap();
        assert_eq!(scan.automaton_kind().is_none(), want == Rule::Whole, "{n}");
        let pattern = literals.join("|");
        let m = StrMatcher::new(&pattern).unwrap();
        assert_eq!(m.tier(), Tier::LiteralSet, "{n}");
        let re = regex::bytes::Regex::new(&pattern).unwrap();
        let theirs: Vec<(usize, usize)> = re.find_iter(hay).map(|g| (g.start(), g.end())).collect();
        assert!(!theirs.is_empty(), "{n}");
        let ours: Vec<(usize, usize)> = scan.find_iter(hay).map(|g| (g.start(), g.end())).collect();
        assert_eq!(ours, theirs, "{n} scan");
        let found: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
        assert_eq!(found, theirs, "{n} matcher");
    }
}

/// [`scan::LiteralScan`] takes the first rule that holds, and finds the
/// leftmost-first match inside a span as aho-corasick's own iterator does.
#[test]
fn literal_scan_takes_the_first_rule_that_holds() {
    use scan::{LiteralScan, rule};
    let rows = literal_scan_rows();
    let long: &[u8] =
        b"the controller_ ran con bundle_ AND controllers, abcab SECRXT sEcReT Failed OR fail pAsSwOrD";
    for (literals, fold, want, hay, first) in rows {
        assert_eq!(rule(literals, *fold), *want, "{literals:?}");
        let scan = LiteralScan::new(literals, *fold).unwrap();
        let hay = hay.as_bytes();
        let found = scan
            .find_in(hay, 0, hay.len())
            .map(|m| (m.start(), m.end()));
        assert_eq!(found, *first, "{literals:?}");
        // A match lies wholly inside its span, and the walk finds Teddy's.
        let walker = scan.walker();
        for from in 0..=hay.len() {
            for to in from..=hay.len() {
                let inside = scan.find_in(hay, from, to);
                assert!(
                    inside.is_none_or(|m| from <= m.start() && m.end() <= to),
                    "{literals:?} {from}..{to}"
                );
                if let Some(w) = walker {
                    assert_eq!(
                        w.find_in(hay, from, to),
                        inside,
                        "{literals:?} {from}..{to}"
                    );
                }
            }
        }
        assert_eq!(scan.find_in(hay, 2, 1), None);
        let ac = aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .ascii_case_insensitive(*fold)
            .build(*literals)
            .unwrap();
        let alternation: Vec<String> = literals.iter().map(|l| regex::escape(l)).collect();
        let re = regex::bytes::RegexBuilder::new(&alternation.join("|"))
            .case_insensitive(*fold)
            .unicode(false)
            .build()
            .unwrap();
        // Every prefix of `long` crosses Teddy's minimum haystack lengths.
        let fixed: [&[u8]; 3] = [hay, b"aab", b"bab ABC ab"];
        for hay in fixed
            .into_iter()
            .chain((0..=long.len()).map(|n| &long[..n]))
        {
            let whole = scan.find_in(hay, 0, hay.len());
            assert_eq!(
                scan.is_match(hay),
                whole.is_some(),
                "{literals:?} on {hay:?}"
            );
            let ours: Vec<(usize, usize)> =
                scan.find_iter(hay).map(|m| (m.start(), m.end())).collect();
            let theirs: Vec<(usize, usize)> =
                ac.find_iter(hay).map(|m| (m.start(), m.end())).collect();
            assert_eq!(ours, theirs, "{literals:?} on {hay:?}");
            // An empty literal follows aho-corasick's empty-match rule, not the regex crate's.
            if literals.iter().all(|l| !l.is_empty()) {
                let regex: Vec<(usize, usize)> =
                    re.find_iter(hay).map(|m| (m.start(), m.end())).collect();
                assert_eq!(
                    ours, regex,
                    "{literals:?} on {hay:?} against the regex crate"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Match offsets are correct
// ---------------------------------------------------------------------------

#[test]
fn find_offsets_for_shape_tier() {
    let m = StrMatcher::new("foo").unwrap();
    let hit = m.find(b"...foo...").unwrap();
    assert_eq!(hit.start, 3);
    assert_eq!(hit.end, 6);
}

#[test]
fn find_offsets_for_literal_set() {
    let m = StrMatcher::new("foo|barbaz").unwrap();
    let hit = m.find(b"_barbaz_").unwrap();
    assert_eq!(hit.start, 1);
    assert_eq!(hit.end, 7);
}

#[test]
fn find_offsets_for_anchored_shape() {
    let m = StrMatcher::new(r"^abc").unwrap();
    let hit = m.find(b"abcxyz").unwrap();
    assert_eq!(hit.start, 0);
    assert_eq!(hit.end, 3);

    assert!(m.find(b"_abcxyz").is_none());
}

// ---------------------------------------------------------------------------
// 7. Public API surface -- rank(), Display, pattern()
// ---------------------------------------------------------------------------

#[test]
fn tier_rank_ordering_is_byte_literal_literalset_regex() {
    assert!(Tier::Byte.rank() > Tier::Literal.rank());
    assert!(Tier::Literal.rank() > Tier::LiteralSet.rank());
    assert!(Tier::LiteralSet.rank() > Tier::Regex.rank());
}

#[test]
fn matcher_tier_display_renders_pascal_case() {
    assert_eq!(Tier::Byte.to_string(), "Byte");
    assert_eq!(Tier::Literal.to_string(), "Literal");
    assert_eq!(Tier::LiteralSet.to_string(), "LiteralSet");
    assert_eq!(Tier::Regex.to_string(), "Regex");
}

#[test]
fn pattern_accessor_round_trips() {
    // pattern() returns the exact input including anchors.
    let m = StrMatcher::new(r"^/api/v1/").unwrap();
    assert_eq!(m.pattern(), "^/api/v1/");
}

#[test]
fn pattern_accessor_preserves_input_verbatim() {
    let inputs = [r"^foo$", r"\bfoo\b", "AKIA|ghp_", "x"];
    for &p in &inputs {
        let m = StrMatcher::new(p).unwrap();
        assert_eq!(m.pattern(), p, "pattern() should be the verbatim input");
    }
}

// ---------------------------------------------------------------------------
// 8. Edge-case haystacks
// ---------------------------------------------------------------------------

#[test]
fn empty_haystack_against_every_tier() {
    // Every pattern here needs at least one byte, so none matches an empty
    // haystack.
    for pattern in ["x", "foo", r"^foo$", "foo|bar", r"\w+@\w+\b"] {
        let m = StrMatcher::new(pattern).unwrap();
        assert!(
            !m.is_match(b""),
            "pattern {pattern:?} matched empty haystack (tier {})",
            m.tier(),
        );
        assert!(m.find(b"").is_none());
        assert_eq!(m.find_iter(b"").count(), 0);
    }
}

#[test]
fn single_byte_haystack_byte_tier() {
    let m = StrMatcher::new("x").unwrap();
    assert!(m.is_match(b"x"));
    assert!(!m.is_match(b"y"));
    let hit = m.find(b"x").unwrap();
    assert_eq!(hit.start, 0);
    assert_eq!(hit.end, 1);
}

#[test]
fn haystack_equals_pattern_in_exact_match() {
    let m = StrMatcher::new(r"^foo$").unwrap();
    assert!(m.is_match(b"foo"));
    assert!(!m.is_match(b"foox"));
    assert!(!m.is_match(b"xfoo"));
    assert!(!m.is_match(b""));
}

#[test]
fn multi_byte_utf8_haystack_does_not_split_literals() {
    // "caf" + U+00E9 in UTF-8 = b"caf\xc3\xa9". A search for "f" should hit
    // position 2. A search for U+00E9 (b"\xc3\xa9") should hit position 3.
    let m = StrMatcher::new("f").unwrap();
    let hit = m.find("café".as_bytes()).unwrap();
    assert_eq!(hit.start, 2);

    let m = StrMatcher::new("\u{e9}").unwrap(); // U+00E9
    assert!(m.tier() == Tier::Byte || m.tier() == Tier::Literal);
    // The literal byte representation of U+00E9 is c3 a9. Our pattern
    // becomes the regex bytes c3 a9 which is a 2-byte literal.
    assert!(m.is_match("café".as_bytes()));
    assert!(!m.is_match(b"cafe"));
}

#[test]
fn long_haystack_with_many_matches() {
    // Build a 4KB haystack with the literal "AKIA" at every 64-byte
    // boundary. find_iter should yield exactly 64 matches.
    let mut hay = Vec::with_capacity(4096);
    for i in 0..64 {
        hay.extend_from_slice(b"AKIA");
        hay.extend_from_slice(&[b'.'; 60]);
        let _ = i;
    }
    let m = StrMatcher::new("AKIA").unwrap();
    assert_eq!(m.find_iter(&hay).count(), 64);
}

// ---------------------------------------------------------------------------
// 9. Regex-tier reasons -- verify each disqualifying feature lands with
//    the documented reason string and a non-trivial hint
// ---------------------------------------------------------------------------

#[test]
fn meta_reason_multiline_anchor() {
    let m = StrMatcher::new(r"(?m)^foo").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    assert_eq!(m.reason(), "multiline-anchor");
}

#[test]
fn meta_reason_unicode_class() {
    // \w with default unicode flag -> unreducible class.
    let m = StrMatcher::new(r"\w\b").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    // Either "unicode-class" or "character class with too many codepoints"
    // is a valid reason.
    let r = m.reason();
    assert!(
        r == "unicode-class" || r == "character class with too many codepoints",
        "unexpected reason: {r}",
    );
}

#[test]
fn meta_reason_for_tier_too_low_error_includes_actionable_hint() {
    let err = StrMatcher::builder()
        .min_tier(Tier::LiteralSet)
        .on_below_min(OnBelowMin::Reject)
        .build(r"(?m)^foo")
        .unwrap_err();
    match err {
        BuildError::TierTooLow { hint, reason, .. } => {
            // Reason is one of our enumerated strings
            assert_eq!(reason, "multiline-anchor");
            // Hint is non-trivial and points at a concrete fix
            assert!(hint.len() > 20, "hint should be actionable: {hint:?}");
            assert!(
                hint.contains("haystack") || hint.contains("line") || hint.contains("accept"),
                "hint should suggest a fix: {hint:?}",
            );
        }
        other => panic!("expected TierTooLow, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 10. min_tier strict-rejection paths
// ---------------------------------------------------------------------------

#[test]
fn min_tier_byte_rejects_literal_tier_pattern() {
    // Multi-byte literal classifies as Literal, not Byte. With
    // min_tier=Byte and Reject, building should fail.
    let err = StrMatcher::builder()
        .min_tier(Tier::Byte)
        .on_below_min(OnBelowMin::Reject)
        .build("foo")
        .unwrap_err();
    match err {
        BuildError::TierTooLow { wanted, got, .. } => {
            assert_eq!(wanted, Tier::Byte);
            assert_eq!(got, Tier::Literal);
        }
        other => panic!("expected TierTooLow, got {other:?}"),
    }
}

#[test]
fn min_tier_byte_accepts_byte_tier_pattern() {
    // Single-byte pattern IS Byte tier -- should build fine even with
    // the strictest min_tier.
    let m = StrMatcher::builder()
        .min_tier(Tier::Byte)
        .on_below_min(OnBelowMin::Reject)
        .build("x")
        .unwrap();
    assert_eq!(m.tier(), Tier::Byte);
}

#[test]
fn min_tier_literal_set_rejects_only_regex_tier() {
    // min_tier=LiteralSet accepts Byte/Literal/LiteralSet, rejects Regex.
    let builder = StrMatcher::builder()
        .min_tier(Tier::LiteralSet)
        .on_below_min(OnBelowMin::Reject);

    assert!(builder.build("x").is_ok()); // Byte
    assert!(builder.build("foo").is_ok()); // Literal
    assert!(builder.build("foo|bar").is_ok()); // LiteralSet
    assert!(builder.build(r"\bfoo\b").is_err()); // Regex
}

// ---------------------------------------------------------------------------
// 11. Set construction edge cases
// ---------------------------------------------------------------------------

#[test]
fn empty_set_construction() {
    let set = StrMatcherSet::new(std::iter::empty::<&str>()).unwrap();
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    assert!(!set.is_match(b"anything"));
    assert!(set.find(b"anything").is_none());
    assert_eq!(set.find_iter(b"anything").count(), 0);
    assert_eq!(set.tier_counts().total(), 0);
}

#[test]
fn single_pattern_set_behaves_like_single_matcher() {
    let solo = StrMatcher::new("AKIA").unwrap();
    let set = StrMatcherSet::new(["AKIA"]).unwrap();
    let hays: &[&[u8]] = &[b"", b"AKIA", b"_AKIA_", b"akia", b"a long AKIA12345 line"];
    for h in hays {
        assert_eq!(solo.is_match(h), set.is_match(h), "divergence on {h:?}");
    }
}

// ---------------------------------------------------------------------------
// 12. find_iter behaviour
// ---------------------------------------------------------------------------

#[test]
fn find_iter_byte_tier_returns_every_position() {
    let m = StrMatcher::new("x").unwrap();
    let hits: Vec<Match> = m.find_iter(b"axbxcxd").collect();
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].start, 1);
    assert_eq!(hits[1].start, 3);
    assert_eq!(hits[2].start, 5);
}

#[test]
fn find_iter_literal_tier_non_overlapping() {
    // Test "aa" against "aaaa": non-overlapping matches at 0 and 2.
    let m = StrMatcher::new("aa").unwrap();
    let hits: Vec<Match> = m.find_iter(b"aaaa").collect();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0], Match { start: 0, end: 2 });
    assert_eq!(hits[1], Match { start: 2, end: 4 });
}

#[test]
fn find_iter_anchored_yields_at_most_one() {
    let m = StrMatcher::new(r"^foo").unwrap();
    let hits: Vec<Match> = m.find_iter(b"foofoo").collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0], Match { start: 0, end: 3 });
}

#[test]
fn find_iter_literal_set_yields_in_order() {
    let m = StrMatcher::new("foo|bar").unwrap();
    let hits: Vec<Match> = m.find_iter(b"X bar Y foo Z").collect();
    assert_eq!(hits.len(), 2);
    // "bar" appears first at offset 2, "foo" at offset 8.
    assert_eq!(hits[0].start, 2);
    assert_eq!(hits[1].start, 8);
}

#[test]
fn set_find_iter_merges_across_patterns_sorted_by_position() {
    let set = StrMatcherSet::new(["foo", "bar", "baz"]).unwrap();
    let hits: Vec<SetMatch> = set.find_iter(b"bar X foo Y baz").collect();
    assert_eq!(hits.len(), 3);
    // Sorted by start: "bar" (pattern 1) at 0, "foo" (pattern 0) at 6,
    // "baz" (pattern 2) at 12.
    assert_eq!(hits[0].start, 0);
    assert_eq!(hits[0].index, 1);
    assert_eq!(hits[1].start, 6);
    assert_eq!(hits[1].index, 0);
    assert_eq!(hits[2].start, 12);
    assert_eq!(hits[2].index, 2);
}

/// 50 literals merge into one AC. `index` maps to input order.
#[test]
fn set_merged_ac_pattern_indices_survive_across_merge_boundary() {
    let patterns: Vec<String> = (0..50).map(|i| format!("tok{i:03}")).collect();
    let set = StrMatcherSet::new(patterns.iter()).unwrap();
    assert_eq!(set.len(), 50);

    let hits: Vec<SetMatch> = set.find_iter(b"tok042 ... tok007").collect();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].index, 42);
    assert_eq!(hits[1].index, 7);
}

/// One alternation pattern -> N literals, all mapping back to the
/// same caller index.
#[test]
fn set_merged_ac_alternation_patterns_map_to_one_input_index() {
    let set = StrMatcherSet::new(["foo|bar|baz", "qux"]).unwrap();
    let hits: Vec<SetMatch> = set.find_iter(b"--foo-- --qux-- --baz--").collect();
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].index, 0); // foo
    assert_eq!(hits[1].index, 1); // qux
    assert_eq!(hits[2].index, 0); // baz
}

/// Anchored patterns stay individual. Unanchored fold into merged.
#[test]
fn set_merged_and_individual_partitions_both_yield_correct_matches() {
    let set = StrMatcherSet::new(["AKIA", "^/api/", "ghp_", "_END$"]).unwrap();
    let hits: Vec<SetMatch> = set.find_iter(b"/api/foo AKIA1234 ghp_xyz _END").collect();
    let idxs: Vec<usize> = hits.iter().map(|h| h.index).collect();
    assert!(idxs.contains(&0));
    assert!(idxs.contains(&1));
    assert!(idxs.contains(&2));
    assert!(idxs.contains(&3));

    assert!(
        !set.find_iter(b"prefix /api/foo").any(|h| h.index == 1),
        "^/api/ must not fire mid-string"
    );
}

/// `LeftmostLongest`: `AKIA1234` wins over `AKIA`.
#[test]
fn set_merged_ac_leftmost_longest_returns_the_longer_literal() {
    let set = StrMatcherSet::new(["AKIA", "AKIA1234"]).unwrap();
    let hits: Vec<SetMatch> = set.find_iter(b"prefix AKIA1234 suffix").collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].index, 1);
    assert_eq!(hits[0].end - hits[0].start, "AKIA1234".len());
}

/// An inline folded literal merges into a set that doesn't fold as its case
/// variants, and one with too many variants, or folded by an option, stays
/// on its own.
#[test]
fn set_merges_inline_folded_members_as_case_variants() {
    // (set fold, dialect, patterns, merged literals, individual patterns)
    let rows: &[(bool, Dialect, &[&str], usize, &[usize])] = &[
        (false, Dialect::Rust, &["(?i)abc", "x"], 9, &[]),
        (false, Dialect::Rust, &["(?i:mon|tue|wed)", "x"], 25, &[]),
        (true, Dialect::Rust, &["(?i)abc", "x"], 2, &[]),
        (false, Dialect::Rust, &["(?i)abcdefghijlm", "x"], 1, &[0]),
        (false, Dialect::Java, &["(?i)hello", "WORLD"], 1, &[0]),
    ];
    let hays = [
        "ABC abc x",
        "Mon TUE wed x",
        "ABCDEFGHIJLM abcdefghijlm x",
        "HELLO world WORLD",
    ];
    for (fold, dialect, patterns, merged, individual) in rows {
        let set = StrMatcher::builder()
            .dialect(*dialect)
            .ascii_case_insensitive(*fold)
            .build_set(patterns.iter())
            .unwrap();
        let label = format!("{patterns:?} fold {fold}");
        assert_eq!(
            set.merged.as_ref().map_or(0, |m| m.pattern_indices.len()),
            *merged,
            "{label}"
        );
        let alone: Vec<usize> = set.individual.iter().map(|(i, _)| *i).collect();
        assert_eq!(alone, *individual, "{label}");
        for (i, p) in patterns.iter().enumerate() {
            // No haystack holds a letter that folds past ASCII.
            let flags = if *fold { "(?i)" } else { "" };
            let re = regex::bytes::Regex::new(&format!("{flags}{p}")).unwrap();
            for hay in hays {
                let want: Vec<(usize, usize)> = re
                    .find_iter(hay.as_bytes())
                    .map(|g| (g.start(), g.end()))
                    .collect();
                let got: Vec<(usize, usize)> = set
                    .find_iter(hay.as_bytes())
                    .filter(|m| m.index == i)
                    .map(|m| (m.start, m.end))
                    .collect();
                assert_eq!(got, want, "{label} pattern {p} on {hay:?}");
            }
        }
    }
}

#[test]
fn byte_level_patterns_match_bytes() {
    let m = StrMatcher::new(r"(?-u)^a.c$").unwrap();
    assert!(m.is_match(b"a\xffc"));
    assert!(!m.is_match(b"a\nc"));
    let m = StrMatcher::new(r"(?-u)\xFF").unwrap();
    assert!(m.is_match(b"x\xffy"));
}

/// The literal extractor reads `^` and `$` as empty, so a set it finds keeps
/// only an outer anchor, and a set anchored at the end takes the longest
/// literal there, not the first hit a scan reaches.
#[test]
fn anchored_literal_sets_agree_with_the_regex() {
    // (pattern, tier)
    let rows = [
        ("^/api/(orders|users)$", Tier::LiteralSet),
        ("^(?:ab|b)c", Tier::LiteralSet),
        ("(?:a|b)c$", Tier::LiteralSet),
        ("(?:a|ab)$", Tier::LiteralSet),
        ("^(a|ab)$", Tier::LiteralSet),
        ("(?:ab|b)$", Tier::LiteralSet),
        ("(?i)(ab)^(ab)", Tier::Regex),
        ("a(?:b|c)^", Tier::Regex),
    ];
    let inputs: [&[u8]; 12] = [
        b"",
        b"x/api/orders",
        b"/api/orders",
        b"/api/users",
        b"xac",
        b"ac",
        b"acx",
        b"bc",
        b"ab",
        b"xb",
        b"ABAB",
        b"a",
    ];
    for (p, tier) in rows {
        for ci in [false, true] {
            let m = StrMatcher::builder()
                .ascii_case_insensitive(ci)
                .build(p)
                .unwrap();
            assert_eq!(m.tier(), tier, "{p} ci {ci}");
            let flags = if ci { "(?i)" } else { "" };
            let re = regex::bytes::Regex::new(&format!("{flags}{p}")).unwrap();
            for input in inputs {
                let found = m.find(input).map(|g| (g.start, g.end));
                let want = re.find(input).map(|g| (g.start(), g.end()));
                assert_eq!(
                    found,
                    want,
                    "{p} ci {ci} on {:?}",
                    String::from_utf8_lossy(input)
                );
                assert_eq!(m.is_match(input), want.is_some());
            }
        }
    }
}

/// Rewrites other engines shipped wrong answers for: an empty group read as
/// an anchor, an optional character kept as required, a group's name taken
/// for a literal. Each matcher answers as the regex does.
#[test]
fn rewrites_that_broke_elsewhere_agree_with_the_regex() {
    let patterns = [
        "()abc",
        "abc()",
        "a()b",
        "^()$",
        "(|)abc",
        "x(?:)y",
        "abc?d",
        "colou?r",
        "ab?c?d",
        "(?P<name>a)b",
        "(?<id>x)y",
        "^(?P<abc>z)$",
    ];
    let inputs: [&[u8]; 16] = [
        b"", b"abc", b"xabc", b"abcx", b"ab", b"abd", b"abcd", b"ad", b"color", b"colour", b"colr",
        b"nameab", b"ab", b"xy", b"idxy", b"abc\n",
    ];
    for p in patterns {
        let m = StrMatcher::new(p).unwrap();
        let re = regex::bytes::Regex::new(p).unwrap();
        for input in inputs {
            assert_eq!(
                m.is_match(input),
                re.is_match(input),
                "{p} on {:?} ({:?} tier)",
                String::from_utf8_lossy(input),
                m.tier()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 9. Captures, replace and split, held to the regex crate
// ---------------------------------------------------------------------------

mod ops {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::*;

    type Spans = Vec<Vec<Option<(usize, usize)>>>;
    type GroupSpans = &'static [Option<(usize, usize)>];

    fn ours(m: &StrMatcher, hay: &[u8]) -> Spans {
        m.captures_iter(hay)
            .map(|c| {
                (0..c.group_len())
                    .map(|i| c.get(i).map(|g| (g.start, g.end)))
                    .collect()
            })
            .collect()
    }

    fn regex_crate(re: &regex::bytes::Regex, hay: &[u8]) -> Spans {
        re.captures_iter(hay)
            .map(|c| c.iter().map(|g| g.map(|g| (g.start(), g.end()))).collect())
            .collect()
    }

    fn first_groups(caps: &Captures) -> Vec<Option<(usize, usize)>> {
        (0..caps.group_len())
            .map(|i| caps.get(i).map(|g| (g.start, g.end)))
            .collect()
    }

    /// Every op on `m` gives the regex crate's answer on `hay`.
    fn assert_ops_agree(m: &StrMatcher, re: &regex::bytes::Regex, hay: &[u8], template: &str) {
        let label = format!("{:?} ({}) on {hay:?}", m.pattern(), m.tier());
        assert_eq!(ours(m, hay), regex_crate(re, hay), "captures_iter {label}");
        assert_eq!(
            m.captures(hay).map(|c| first_groups(&c)),
            re.captures(hay)
                .map(|c| c.iter().map(|g| g.map(|g| (g.start(), g.end()))).collect()),
            "captures {label}"
        );
        let found: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
        let want: Vec<(usize, usize)> = re.find_iter(hay).map(|g| (g.start(), g.end())).collect();
        assert_eq!(found, want, "find_iter {label}");
        let rep = m.replacement(template, ReplaceSyntax::Rust);
        for limit in 0..3 {
            assert_eq!(
                m.replacen(hay, limit, &rep).as_ref(),
                re.replacen(hay, limit, template.as_bytes()).as_ref(),
                "replacen {limit} {template:?} {label}"
            );
            if let (Ok(text), Ok(text_re)) =
                (std::str::from_utf8(hay), regex::Regex::new(re.as_str()))
            {
                assert_eq!(
                    m.replacen_str(text, limit, &rep),
                    text_re.replacen(text, limit, template),
                    "replacen_str {limit} {template:?} {label}"
                );
            }
        }
        if let (Some(caps), Some(want)) = (m.captures(hay), re.captures(hay)) {
            let (mut got, mut expanded) = (Vec::new(), Vec::new());
            caps.expand(hay, &rep, &mut got);
            want.expand(template.as_bytes(), &mut expanded);
            assert_eq!(got, expanded, "expand {template:?} {label}");
        }
        for limit in 0..4 {
            let got: Vec<&[u8]> = m.splitn(hay, limit).collect();
            let want: Vec<&[u8]> = re.splitn(hay, limit).collect();
            assert_eq!(got, want, "splitn {limit} {label}");
        }
        let got: Vec<&[u8]> = m.split(hay).collect();
        let want: Vec<&[u8]> = re.split(hay).collect();
        assert_eq!(got, want, "split {label}");
        assert_counts_agree(m, re, hay, &label);
    }

    /// `count` on each iterator, fresh, a match in, and folded, gives the
    /// regex crate's.
    fn assert_counts_agree(m: &StrMatcher, re: &regex::bytes::Regex, hay: &[u8], label: &str) {
        let want = re.find_iter(hay).count();
        assert_eq!(m.find_iter(hay).count(), want, "find_iter count {label}");
        assert_eq!(
            m.captures_iter(hay).count(),
            want,
            "captures_iter count {label}"
        );
        assert_eq!(
            m.find_iter(hay).fold(0, |n, _| n + 1),
            want,
            "find_iter fold {label}"
        );
        let mut it = m.find_iter(hay);
        let first = it.next();
        assert_eq!(first.is_some(), want > 0, "find_iter first {label}");
        assert_eq!(it.count(), want.saturating_sub(1), "find_iter rest {label}");
        let mut it = m.captures_iter(hay);
        it.next();
        assert_eq!(
            it.count(),
            want.saturating_sub(1),
            "captures_iter rest {label}"
        );
        assert_eq!(
            m.split(hay).count(),
            re.split(hay).count(),
            "split count {label}"
        );
        for limit in [0, 1, 2, usize::MAX] {
            assert_eq!(
                m.splitn(hay, limit).count(),
                re.splitn(hay, limit).count(),
                "splitn {limit} count {label}"
            );
        }
    }

    /// `count` gives as many matches and pieces as `next` does, fresh and a
    /// match in, on each tier and under each rule for empty matches: none
    /// empty, the regex crate's and Java's.
    #[test]
    fn count_agrees_with_next_on_each_tier_and_empty_rule() {
        fn by_next<T>(mut it: impl Iterator<Item = T>) -> usize {
            let mut n = 0;
            while it.next().is_some() {
                n += 1;
            }
            n
        }
        let hay = b"user=alice id=42 x y=  ab12 cd\n";
        let mut seen = std::collections::BTreeSet::new();
        for pattern in [
            "=",
            "[ =]",
            "[ =x]",
            "id",
            "user|id",
            "^user",
            "cd$",
            r"(\w+)=(\S+)",
            r"[a-z]*\d*",
            r"\w+$",
            "a*",
        ] {
            for java in [false, true] {
                let m = StrMatcher::builder()
                    .java_line_end(java)
                    .java_empty_matches(java)
                    .build(pattern)
                    .unwrap();
                seen.insert(m.tier().to_string());
                let label = format!("{pattern:?} java {java} ({})", m.tier());
                let n = by_next(m.find_iter(hay));
                assert_eq!(m.find_iter(hay).count(), n, "find_iter {label}");
                assert_eq!(m.captures_iter(hay).count(), n, "captures_iter {label}");
                let mut it = m.find_iter(hay);
                it.next();
                assert_eq!(it.count(), n.saturating_sub(1), "find_iter rest {label}");
                let mut it = m.captures_iter(hay);
                it.next();
                assert_eq!(
                    it.count(),
                    n.saturating_sub(1),
                    "captures_iter rest {label}"
                );
                for limit in [0, 1, 2, usize::MAX] {
                    assert_eq!(
                        m.splitn(hay, limit).count(),
                        by_next(m.splitn(hay, limit)),
                        "splitn {limit} {label}"
                    );
                }
            }
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    /// A `captures_iter` on the Regex tier dropped before its first `next`
    /// gives back the cache it took, so the next takes it again.
    #[test]
    fn a_captures_iter_dropped_unadvanced_gives_its_cache_back() {
        let m = StrMatcher::new(r"\b(\w+)=(\S+)").unwrap();
        let Plan::Meta(regex) = &m.plan else {
            panic!("{} isn't on the Regex tier", m.tier());
        };
        drop(m.captures_iter(b"a=1 b=2"));
        let made = regex.made();
        drop(m.captures_iter(b"a=1 b=2"));
        let mut it = m.captures_iter(b"a=1 b=2");
        assert!(it.next().is_some());
        drop(it);
        assert_eq!(m.captures_iter(b"a=1 b=2").count(), 2);
        assert_eq!(regex.made(), made);
    }

    #[test]
    fn captures_read_every_group_on_each_tier() {
        // (pattern, tier, haystack, group spans of the first match)
        let rows: &[(&str, Tier, &str, GroupSpans)] = &[
            (
                "(foo)",
                Tier::Literal,
                "a foo",
                &[Some((2, 5)), Some((2, 5))],
            ),
            ("x(y)z", Tier::Literal, "xyz", &[Some((0, 3)), Some((1, 2))]),
            ("^(ab)", Tier::Literal, "abc", &[Some((0, 2)), Some((0, 2))]),
            (
                "(foo|bar)baz",
                Tier::LiteralSet,
                "barbaz",
                &[Some((0, 6)), Some((0, 3))],
            ),
            (
                "(a)|(b)",
                Tier::LiteralSet,
                "b",
                &[Some((0, 1)), None, Some((0, 1))],
            ),
            (
                r"(\d+)-(\d+)",
                Tier::Regex,
                "10-20",
                &[Some((0, 5)), Some((0, 2)), Some((3, 5))],
            ),
            (
                r"\b(\d+)-(\d+)",
                Tier::Regex,
                "10-20",
                &[Some((0, 5)), Some((0, 2)), Some((3, 5))],
            ),
            ("foo", Tier::Literal, "foo", &[Some((0, 3))]),
        ];
        for (pattern, tier, hay, want) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            assert_eq!(m.tier(), *tier, "{pattern}");
            let caps = m.captures(hay.as_bytes()).unwrap();
            assert_eq!(&first_groups(&caps), want, "{pattern} on {hay:?}");
            assert!(m.captures(b"nothing").is_none(), "{pattern} on a miss");
        }
    }

    #[test]
    fn named_groups_resolve_by_name() {
        let m = StrMatcher::new(r"^(?P<level>\w+) (?P<msg>.*)$").unwrap();
        assert_eq!(m.group_len(), 3);
        let names: Vec<Option<&str>> = m.group_names().collect();
        assert_eq!(names, [None, Some("level"), Some("msg")]);
        assert_eq!(
            (m.group_index("msg"), m.group_index("nope")),
            (Some(2), None)
        );
        let mut caps = m.create_captures();
        assert!(m.captures_into(b"WARN disk full", &mut caps));
        assert_eq!(caps.name("level").map(|g| (g.start, g.end)), Some((0, 4)));
        assert_eq!(caps.name("msg").map(|g| (g.start, g.end)), Some((5, 14)));
        assert!(!m.captures_into(b"", &mut caps));
        assert!(!caps.is_match());
        assert_eq!(caps.get(1), None);
        // Room from another matcher with a different group count is replaced.
        let mut small = StrMatcher::new("x").unwrap().create_captures();
        assert!(m.captures_into(b"INFO ok", &mut small));
        assert_eq!(small.name("msg").map(|g| (g.start, g.end)), Some((5, 7)));
        // Expansion by name: no match, or a haystack too short for a group,
        // writes only the text around it.
        let rep = m.replacement("${msg} ($level)", ReplaceSyntax::Rust);
        for (groups, hay, want) in [
            (&small, &b"INFO ok"[..], &b"ok (INFO)"[..]),
            (&small, b"INF", b" ()"),
            (&caps, b"WARN disk full", b" ()"),
        ] {
            let mut out = b"> ".to_vec();
            groups.expand(hay, &rep, &mut out);
            assert_eq!(&out[2..], want, "{}", String::from_utf8_lossy(hay));
        }
    }

    /// Room from a matcher with the same group count and other names reads
    /// by this matcher's names, not the old ones.
    #[test]
    fn room_from_a_matcher_with_other_group_names_is_replaced() {
        let old = StrMatcher::new(r"(?P<old>a)").unwrap();
        let new = StrMatcher::new(r"(?P<new>b)").unwrap();
        let plain = StrMatcher::new(r"(c)").unwrap();
        let span = |caps: &Captures, name: &str| caps.name(name).map(|g| (g.start, g.end));
        let mut caps = old.create_captures();
        assert!(old.captures_into(b"a", &mut caps));
        assert_eq!(span(&caps, "old"), Some((0, 1)));
        assert!(new.captures_into(b"b", &mut caps));
        assert_eq!(span(&caps, "new"), Some((0, 1)));
        assert_eq!(span(&caps, "old"), None);
        assert!(plain.captures_into(b"c", &mut caps));
        assert_eq!(span(&caps, "new"), None);
        assert_eq!(caps.get(1).map(|g| (g.start, g.end)), Some((0, 1)));
        assert!(old.captures_into_str("a", &mut caps));
        assert_eq!(span(&caps, "old"), Some((0, 1)));
    }

    /// `` $` `` and `$'` write nothing where the haystack doesn't reach the
    /// match the groups came from.
    #[test]
    fn expanding_before_and_after_past_a_short_haystack_writes_nothing() {
        let m = StrMatcher::new(r"b+").unwrap();
        let caps = m.captures(b"aabbbcc").unwrap();
        let rep = m.replacement("[$`|$&|$']", ReplaceSyntax::JavaScript);
        for (hay, want) in [
            (&b"aabbbcc"[..], "[aa|bbb|cc]"),
            (b"aabbb", "[aa|bbb|]"),
            (b"aab", "[aa||]"),
            (b"a", "[||]"),
            (b"", "[||]"),
        ] {
            let mut out = Vec::new();
            caps.expand(hay, &rep, &mut out);
            assert_eq!(
                String::from_utf8_lossy(&out),
                want,
                "{}",
                String::from_utf8_lossy(hay)
            );
        }
    }

    #[test]
    fn expanding_a_reference_without_a_match_writes_nothing() {
        let m = StrMatcher::new(r"b*").unwrap();
        let rep = m.replacement("[$`|$&|$'|$<x>]", ReplaceSyntax::JavaScript);
        let expand = |caps: &Captures| {
            let mut out = Vec::new();
            caps.expand(b"abc", &rep, &mut out);
            String::from_utf8(out).unwrap()
        };
        let mut caps = m.create_captures();
        assert_eq!(expand(&caps), "[|||$<x>]", "never matched");
        // An empty match at 0 has a haystack after it.
        assert!(m.captures_into(b"abc", &mut caps));
        assert_eq!(expand(&caps), "[||abc|$<x>]");
        let other = StrMatcher::new("z").unwrap();
        assert!(!other.captures_into(b"abc", &mut caps));
        assert_eq!(expand(&caps), "[|||$<x>]", "a miss");
    }

    #[test]
    fn a_name_with_no_close_after_it_is_text() {
        let m = StrMatcher::new("(?P<x>a)").unwrap();
        for (template, want) in [
            ("$<x>$<x", "a$<x"),
            ("$<$<", "$<$<"),
            (">$<", ">$<"),
            ("$<>-", "-"),
            ("$<$<x>", ""),
            ("$<x>$<y>$&", "aa"),
        ] {
            let rep = m.replacement(template, ReplaceSyntax::JavaScript);
            assert_eq!(m.replace_str("a", &rep), want, "{template}");
        }
    }

    /// `try_replacement` fails where Java's `Matcher.replaceAll` throws, read
    /// from `Matcher.appendReplacement`'s source and a Java gsub run.
    #[test]
    #[allow(
        clippy::literal_string_with_formatting_args,
        reason = "Java replacement text"
    )]
    fn try_replacement_fails_where_java_throws() {
        use ReplaceError::{
            BadName, IllegalReference, MissingGroup, NoGroup, NoGroupNamed, TrailingBackslash,
        };
        let m = StrMatcher::new("(a)(?<n>b)").unwrap();
        let named = |name: &str, at| NoGroupNamed {
            name: name.into(),
            offset: at,
        };
        let rows: &[(&str, Option<ReplaceError>)] = &[
            ("$1_x", None),
            ("$12", None),
            ("${n}", None),
            (r"\$1", None),
            (r"\\", None),
            ("plain", None),
            (
                "$3",
                Some(NoGroup {
                    number: 3,
                    offset: 0,
                }),
            ),
            ("$", Some(MissingGroup { offset: 0 })),
            ("x$", Some(MissingGroup { offset: 1 })),
            ("$$", Some(IllegalReference { offset: 0 })),
            ("$n", Some(IllegalReference { offset: 0 })),
            ("${m}", Some(named("m", 0))),
            ("${1}", Some(BadName { offset: 0 })),
            ("${}", Some(BadName { offset: 0 })),
            ("${n", Some(BadName { offset: 0 })),
            ("${my_n}", Some(BadName { offset: 0 })),
            (r"a\", Some(TrailingBackslash { offset: 1 })),
        ];
        for (text, want) in rows {
            let got = m.try_replacement(text, ReplaceSyntax::Java);
            assert_eq!(got.as_ref().err(), want.as_ref(), "{text:?}");
            if let Ok(rep) = got {
                let loose = m.replacement(text, ReplaceSyntax::Java);
                assert_eq!(
                    m.replace_all(b"ab", &rep),
                    m.replace_all(b"ab", &loose),
                    "{text:?}"
                );
            }
        }
        for syntax in [ReplaceSyntax::Rust, ReplaceSyntax::Literal] {
            assert!(m.try_replacement("$", syntax).is_ok(), "{syntax:?}");
        }
    }

    /// A replace over a `str` skips an empty match inside a character, and
    /// writes a replacement that isn't UTF-8 through the byte replace.
    #[test]
    fn replace_str_matches_the_byte_replace() {
        let rows: &[(&str, &str, &str, &str)] = &[
            (r"\d+$", "X", "connection 12345", "connection X"),
            (r"(\d+)-(\d+)", "$2-$1", "10-20 \u{e9}", "20-10 \u{e9}"),
            (
                "(?<k>\\w+)=(?<v>\\w+)",
                "${v}=${k}",
                "a=1 \u{e9}t\u{e9}=2",
                "1=a 2=\u{e9}t\u{e9}",
            ),
            ("\u{e9}", "e", "caf\u{e9} cr\u{e8}me", "cafe cr\u{e8}me"),
            ("x", "\u{1f600}", "axbx", "a\u{1f600}b\u{1f600}"),
            ("z", "y", "\u{e9}t\u{e9}", "\u{e9}t\u{e9}"),
            ("b*", "-", "\u{e9}a", "-\u{e9}-a-"),
        ];
        for (pattern, with, hay, want) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let rep = m.replacement(with, ReplaceSyntax::Java);
            let got = m.replace_all_str(hay, &rep);
            assert_eq!(got, *want, "{pattern} on {hay:?}");
            assert_eq!(
                matches!(got, Cow::Borrowed(_)),
                hay == want,
                "{pattern}: borrows only when nothing matched"
            );
        }
        let m = StrMatcher::new("x").unwrap();
        let bytes = m.replacement(b"\xff", ReplaceSyntax::Literal);
        assert_eq!(m.replace_all_str("axb", &bytes), "a\u{fffd}b");
        // An empty match inside a character is skipped there too.
        let m = StrMatcher::new("a*").unwrap();
        let bytes = m.replacement([0xff], ReplaceSyntax::Literal);
        let (got, count) = m.try_replacen_str_counted("\u{e9}", 0, &bytes).unwrap();
        assert_eq!((got.as_ref(), count), ("\u{fffd}\u{e9}\u{fffd}", 2));
        let (got, count) = m.try_replacen_str_counted("\u{e9}", 2, &bytes).unwrap();
        assert_eq!((got.as_ref(), count), ("\u{fffd}\u{e9}\u{fffd}", 2));
    }

    #[test]
    fn replace_agrees_with_the_consumer_cases() {
        use ReplaceSyntax::{Java, Literal, Rust};
        // (pattern, syntax, replacement, haystack, result)
        let rows: &[(&str, ReplaceSyntax, &str, &str, &str)] = &[
            (r"\s+", Rust, " ", "a  b", "a b"),
            (r"\s+", Java, " ", "a \t b  c", "a b c"),
            (r"(\d+)-(\d+)", Rust, "$2-$1", "10-20", "20-10"),
            (r"(\d+)-(\d+)", Java, "$2-$1", "10-20", "20-10"),
            ("(a)", Java, "$1_x", "a", "a_x"),
            ("(a)", Rust, "$1_x", "a", ""),
            (r"\\{2,}", Java, r"\\", r"CORP\\\user", r"CORP\user"),
            (
                r"\\\\",
                Java,
                r"\\",
                r"HKLM\\SOFTWARE\\Bad",
                r"HKLM\SOFTWARE\Bad",
            ),
            (r"\\\\\\\\", Java, r"\\\\", r"a\\\\b", r"a\\b"),
            ("(a)", Java, r"\$1", "a", "$1"),
            ("(a)", Java, "$1", "a", "a"),
            (r"([+-])(\d):(\d\d)", Java, "$10$2:$3", "-5:00", "-05:00"),
            ("(a)(b)", Java, "${1}_${2}", "ab", "a_b"),
            ("(?P<x>a)", Java, "${x}!", "a", "a!"),
            ("(a)", Java, "$", "a", "$"),
            ("(a)", Java, "$x", "a", "$x"),
            ("(a)", Java, "${", "a", "${"),
            ("(a)", Java, r"x\", "a", r"x\"),
            ("(a)", Java, "$9", "a", ""),
            ("(a)", Java, "\\\u{e9}", "a", "\u{e9}"),
            ("(a)", Literal, "$1", "a", "$1"),
            ("(a)", Literal, r"\\", "a", r"\\"),
            ("(a)", Rust, "$$1", "a", "$1"),
            (r"^0*(?P<suffix>[0-9]+)", Rust, "$suffix", "000443", "443"),
            ("a", Rust, "b", "xyz", "xyz"),
            ("o", Java, "0", "foo", "f00"),
        ];
        for (pattern, syntax, with, hay, want) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let rep = m.replacement(with, *syntax);
            let got = m.replace_all(hay.as_bytes(), &rep);
            assert_eq!(
                m.replace_all_str(hay, &rep).as_bytes(),
                got.as_ref(),
                "replace_all_str {pattern} {with:?} on {hay:?}"
            );
            assert_eq!(
                String::from_utf8_lossy(&got),
                *want,
                "{pattern} {syntax:?} {with:?} on {hay:?}"
            );
            if *syntax == Rust {
                let re = regex::bytes::Regex::new(pattern).unwrap();
                let theirs = re.replace_all(hay.as_bytes(), with.as_bytes());
                assert_eq!(got.as_ref(), theirs.as_ref(), "{pattern} {with:?}");
            }
            // The first match expanded in place reads as `replace` writes it.
            let hay = hay.as_bytes();
            if let Some(caps) = m.captures(hay)
                && let Some(whole) = caps.get(0)
            {
                let mut out = hay[..whole.start].to_vec();
                caps.expand(hay, &rep, &mut out);
                out.extend_from_slice(&hay[whole.end..]);
                let replaced = m.replace(hay, &rep);
                assert_eq!(out, replaced.as_ref(), "expand {pattern} {with:?}");
            }
        }
    }

    #[test]
    fn replace_counts_and_borrows_a_miss() {
        let m = StrMatcher::new("a").unwrap();
        let rep = m.replacement("b", ReplaceSyntax::Rust);
        assert_eq!(m.replace(b"aaaa", &rep).as_ref(), b"baaa");
        assert_eq!(m.replacen(b"aaaa", 2, &rep).as_ref(), b"bbaa");
        assert_eq!(m.replacen(b"aaaa", 0, &rep).as_ref(), b"bbbb");
        assert_eq!(m.replace_all(b"aaaa", &rep).as_ref(), b"bbbb");
        // A miss borrows on every tier and expansion.
        let rows = [
            ("a", "b"),
            ("a", "<$0>"),
            ("(a)", "$1"),
            (r"(\d+)x", "$1"),
            (r"\s+", " "),
        ];
        for (pattern, with) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let rep = m.replacement(with, ReplaceSyntax::Rust);
            let got = m.replace_all(b"zzz", &rep);
            assert!(matches!(got, Cow::Borrowed(_)), "{pattern} {with}");
        }
    }

    /// With every match at least a byte long, a match that ends the haystack
    /// is the last and the search after it is skipped. Every op still gives
    /// the regex crate's answer on every other sample line, cut to end in
    /// digits, in spaces and in a newline, and on a few short lines.
    #[test]
    fn replace_stops_at_a_match_that_ends_the_haystack() {
        // (pattern, no match can be empty)
        let patterns: &[(&str, bool)] = &[
            (r"\d+$", true),
            (r"\s+$", true),
            (r"\d+\z", true),
            (r"(\d+)$", true),
            (r"\d+", true),
            ("ing$", true),
            (r"a*$", false),
            ("$", false),
        ];
        let text = include_str!("../../../../../../tests/fixtures/public/lines.jsonl");
        let mut hays: Vec<String> = ["", "7", "12 34", "a1 22  ", "string", "\n", "  "]
            .map(str::to_owned)
            .into();
        for record in text.lines().step_by(2) {
            let record: serde_json::Value = serde_json::from_str(record).unwrap();
            let line = record["line"].as_str().unwrap();
            let digits = line
                .rfind(|c: char| c.is_ascii_digit())
                .map_or(line, |at| &line[..=at]);
            hays.extend([
                line.to_owned(),
                digits.to_owned(),
                format!("{digits}  "),
                format!("{digits}\n"),
            ]);
        }
        for (pattern, non_empty) in patterns {
            let m = StrMatcher::new(pattern).unwrap();
            assert_eq!(m.non_empty, *non_empty, "{pattern}");
            let re = regex::bytes::Regex::new(pattern).unwrap();
            // A replacement with no `$` writes text, `$0` the match and `$1` a group.
            for template in ["X", "<$0>", "$1!"] {
                for hay in &hays {
                    assert_ops_agree(&m, &re, hay.as_bytes(), template);
                }
            }
        }
    }

    /// The same patterns read as Java reads them.
    #[test]
    fn java_replace_after_a_match_at_the_end_reads_as_java() {
        // (pattern, replacement, haystack, result), each result the one
        // OpenJDK 25.0.5.1 gave for `Matcher.replaceAll`.
        let rows: &[(&str, &str, &str, &str)] = &[
            (r"\d+$", "X", "abc 123\n", "abc X\n"),
            (r"\d+$", "X", "abc 123\r\n", "abc X\r\n"),
            (r"\d+$", "X", "abc 123", "abc X"),
            (r"\d+$", "X", "abc 123\n\n", "abc 123\n\n"),
            (r"\d+$", "X", "123\n456", "123\nX"),
            (r"\s+$", "X", "abc  \n", "abcX"),
            (r"\s+$", "X", "abc  ", "abcX"),
            (r"\d+\z", "X", "abc 123\n", "abc 123\n"),
            (r"\d+\z", "X", "abc 123", "abc X"),
            (r"a*$", "X", "baa\n", "bXX\nX"),
            ("$", "X", "abc\n", "abcX\nX"),
            ("$", "X", "abc", "abcX"),
            (r"(\d+)$", "<$1>", "x 42\n", "x <42>\n"),
            (r"(\d+)$", "<$1>", "x 42", "x <42>"),
        ];
        for (pattern, with, hay, want) in rows {
            let m = java_all(pattern, false);
            let rep = m.replacement(with, ReplaceSyntax::Java);
            assert_eq!(
                m.replace_all_str(hay, &rep),
                *want,
                "replace_all_str {pattern} on {hay:?}"
            );
            assert_eq!(
                m.replace_all(hay.as_bytes(), &rep).as_ref(),
                want.as_bytes(),
                "replace_all {pattern} on {hay:?}"
            );
        }
    }

    /// Every `str` op on `m` gives the regex crate's `str` answer on `hay`.
    fn assert_str_ops_agree(m: &StrMatcher, re: &regex::Regex, hay: &str) {
        let label = format!("{:?} ({}) on {hay:?}", m.pattern(), m.tier());
        let span = |g: Match| (g.start, g.end);
        let theirs = |g: regex::Match<'_>| (g.start(), g.end());
        assert_eq!(
            m.is_match_str(hay),
            re.is_match(hay),
            "is_match_str {label}"
        );
        assert_eq!(
            m.find_str(hay).map(span),
            re.find(hay).map(theirs),
            "find_str {label}"
        );
        let found: Vec<(usize, usize)> = m.find_iter_str(hay).map(span).collect();
        let want: Vec<(usize, usize)> = re.find_iter(hay).map(theirs).collect();
        assert_eq!(found, want, "find_iter_str {label}");
        let groups = |c: &regex::Captures<'_>| -> Vec<Option<(usize, usize)>> {
            c.iter().map(|g| g.map(theirs)).collect()
        };
        let want_first = re.captures(hay).map(|c| groups(&c));
        assert_eq!(
            m.captures_str(hay).map(|c| first_groups(&c)),
            want_first,
            "captures_str {label}"
        );
        let mut room = m.create_captures();
        assert_eq!(
            m.captures_into_str(hay, &mut room)
                .then(|| first_groups(&room)),
            want_first,
            "captures_into_str {label}"
        );
        let all: Vec<Vec<Option<(usize, usize)>>> =
            m.captures_iter_str(hay).map(|c| first_groups(&c)).collect();
        let want_all: Vec<Vec<Option<(usize, usize)>>> =
            re.captures_iter(hay).map(|c| groups(&c)).collect();
        assert_eq!(all, want_all, "captures_iter_str {label}");
        assert_eq!(
            m.split_str(hay).collect::<Vec<&str>>(),
            re.split(hay).collect::<Vec<&str>>(),
            "split_str {label}"
        );
        for limit in 0..4 {
            assert_eq!(
                m.splitn_str(hay, limit).collect::<Vec<&str>>(),
                re.splitn(hay, limit).collect::<Vec<&str>>(),
                "splitn_str {limit} {label}"
            );
        }
    }

    /// Patterns that match empty, and some that don't, so an empty match can
    /// fall between the bytes of a character.
    const STR_PATTERNS: &[&str] = &[
        "a*",
        r"\b",
        r"\B",
        "(?:)",
        r"(a*)(\u{e9}?)",
        r"\w*",
        "[^ ]*",
        "x*?",
        "(?:a|)",
        r"\p{L}*",
        "$",
        "^",
        r"\d+",
        r"\w+",
        r"\s+",
        "\u{e9}",
        r"(\w)(\w*)",
    ];

    /// The `str` ops give the regex crate's answer, where the bytes ops put an
    /// empty match between the bytes of a character. The haystacks are the
    /// non-ASCII strings in the committed fixtures, every other sample line,
    /// and short ones with 2, 3 and 4 byte characters.
    #[test]
    fn str_ops_agree_with_the_regex_crate_on_multibyte_text() {
        let mut hays: Vec<String> = [
            "",
            "a",
            "\u{e9}",
            "\u{e9}a",
            "a\u{e9}b",
            "\u{e9}\u{e9}",
            "\u{65e5}\u{672c}\u{8a9e}",
            "a\u{1f600}b",
            " \u{e9} ",
            "x\u{e9} y\u{3000}z",
            "caf\u{e9} cr\u{e8}me 42",
        ]
        .map(str::to_owned)
        .into();
        let expected = include_str!("../../../../../../tests/fixtures/scrub/pii_expected.json");
        let expected: serde_json::Value = serde_json::from_str(expected).unwrap();
        let mut stack = vec![&expected];
        while let Some(value) = stack.pop() {
            match value {
                serde_json::Value::String(text) if !text.is_ascii() => hays.push(text.clone()),
                serde_json::Value::Array(items) => stack.extend(items),
                serde_json::Value::Object(map) => stack.extend(map.values()),
                _ => {}
            }
        }
        let lines = include_str!("../../../../../../tests/fixtures/public/lines.jsonl");
        for record in lines.lines().step_by(2) {
            let record: serde_json::Value = serde_json::from_str(record).unwrap();
            hays.push(record["line"].as_str().unwrap().to_owned());
        }
        for pattern in STR_PATTERNS {
            let m = StrMatcher::new(pattern).unwrap();
            let re = regex::Regex::new(pattern).unwrap();
            for hay in &hays {
                assert_str_ops_agree(&m, &re, hay);
            }
        }
        // The bytes ops keep the regex crate's bytes answer.
        let m = StrMatcher::new("a*").unwrap();
        let spans: Vec<(usize, usize)> = m
            .find_iter("\u{e9}".as_bytes())
            .map(|g| (g.start, g.end))
            .collect();
        assert_eq!(spans, [(0, 0), (1, 1), (2, 2)]);
        let spans: Vec<(usize, usize)> = m
            .find_iter_str("\u{e9}")
            .map(|g| (g.start, g.end))
            .collect();
        assert_eq!(spans, [(0, 0), (2, 2)]);
    }

    /// A dialect that reads characters finds no empty match inside one, whichever
    /// span of the text a search is given.
    #[test]
    fn a_dialects_empty_match_is_never_inside_a_character() {
        for hay in ["\u{e9}", "\u{65e5}a", "a\u{1f600}\u{e9}"] {
            let spans = (0..=hay.len()).flat_map(|to| (0..=to).map(move |from| (from, to)));
            let spans: Vec<(usize, usize)> = spans.collect();
            for dialect in [Dialect::Java, Dialect::Pcre, Dialect::Python] {
                let build = |p: &&str| StrMatcher::builder().dialect(dialect).build(p).ok();
                for m in STR_PATTERNS.iter().filter_map(build) {
                    for &(from, to) in &spans {
                        let at = m.find_within(hay.as_bytes(), from, to).map(|g| g.start);
                        assert!(
                            at.is_none_or(|at| hay.is_char_boundary(at)),
                            "{dialect:?} {} on {hay} {from}..{to}: {at:?}",
                            m.pattern()
                        );
                    }
                    let mut all = m.find_iter(hay.as_bytes());
                    assert!(
                        all.all(|g| hay.is_char_boundary(g.start)),
                        "{dialect:?} {}",
                        m.pattern()
                    );
                }
            }
        }
    }

    /// A pattern read as bytes can match part of a character. The `str` ops
    /// skip that match, so every offset they give cuts the text into `&str`.
    #[test]
    fn str_ops_skip_a_match_that_splits_a_character() {
        type Row = (
            &'static str,
            &'static str,
            &'static [(usize, usize)],
            &'static [(usize, usize)],
        );
        // (pattern, haystack, bytes matches, str matches)
        let rows: &[Row] = &[
            (r"(?-u:\xC3)", "\u{e9}a", &[(0, 1)], &[]),
            (r"(?-u:\xA9)a", "\u{e9}a", &[(1, 3)], &[]),
            (r"(?-u:\xC3|a)", "\u{e9}a", &[(0, 1), (2, 3)], &[(2, 3)]),
            (r"(?-u:[\x80-\xFF]+)", "a\u{e9}b", &[(1, 3)], &[(1, 3)]),
            (
                r"b*",
                "\u{e9}a",
                &[(0, 0), (1, 1), (2, 2), (3, 3)],
                &[(0, 0), (2, 2), (3, 3)],
            ),
        ];
        for (pattern, hay, bytes, text) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let got: Vec<(usize, usize)> = m
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(got, *bytes, "find_iter {pattern} on {hay:?}");
            let got: Vec<(usize, usize)> = m.find_iter_str(hay).map(|g| (g.start, g.end)).collect();
            assert_eq!(got, *text, "find_iter_str {pattern} on {hay:?}");
            assert_eq!(
                m.find_str(hay).map(|g| (g.start, g.end)),
                text.first().copied(),
                "find_str {pattern} on {hay:?}"
            );
            for from in 0..hay.len() + 2 {
                let kept = text.iter().copied().find(|m| m.0 >= from);
                let got = m.try_find_from_str(hay, from).unwrap();
                let got = got.map(|g| (g.start, g.end));
                assert_eq!(
                    got, kept,
                    "try_find_from_str {pattern} on {hay:?} from {from}"
                );
            }
            assert_eq!(
                m.is_match_str(hay),
                !text.is_empty(),
                "is_match_str {pattern}"
            );
            assert_eq!(
                m.captures_str(hay)
                    .and_then(|c| c.get(0))
                    .map(|g| (g.start, g.end)),
                text.first().copied(),
                "captures_str {pattern} on {hay:?}"
            );
            // Cutting at each kept match never panics.
            let pieces = m.split_str(hay).count();
            assert_eq!(pieces, text.len() + 1, "split_str {pattern} on {hay:?}");
        }
        // The match skipped at 1..2 rules out the empty one at its end, but not under Java's rule.
        for (java, first) in [(false, None), (true, Some((2, 2)))] {
            let m = StrMatcher::builder()
                .java_empty_matches(java)
                .build(r"(?-u:\xA9)|$")
                .unwrap();
            let hay = "\u{e9}";
            assert_eq!(m.find_str(hay).map(|g| (g.start, g.end)), first, "{java}");
            for (from, want) in [(0, first), (1, Some((2, 2))), (2, Some((2, 2))), (3, None)] {
                let got = m.try_find_from_str(hay, from).unwrap();
                let got = got.map(|g| (g.start, g.end));
                assert_eq!(got, want, "java {java} from {from}");
            }
        }
    }

    /// Every `str` op against the regex crate's `str` API over the corpus: each
    /// non-ASCII line of every committed source, which holds the big list of
    /// naughty strings and the regex crate's own Unicode test data, under each
    /// pattern in `STR_PATTERNS`. One ASCII line in 500 goes along, and a file
    /// that is one record is read a line at a time.
    #[test]
    fn str_ops_agree_with_the_regex_crate_over_the_corpus() {
        use std::collections::BTreeSet;

        use crate::sub::strmatch::shared_tests::corpus::{
            MANIFEST, Unit, for_each_record_of, lines,
        };

        let pairs: Vec<(StrMatcher, regex::Regex)> = STR_PATTERNS
            .iter()
            .map(|p| (StrMatcher::new(p).unwrap(), regex::Regex::new(p).unwrap()))
            .collect();
        let tags: BTreeSet<&str> = MANIFEST
            .iter()
            .flat_map(|s| &s.files)
            .flat_map(|f| f.tags.iter().map(String::as_str))
            .collect();
        let tags: Vec<&str> = tags.into_iter().collect();
        let (mut non_ascii, mut ascii, mut skipped) = (0_usize, 0_usize, 0_usize);
        let mut inside = 0_usize;
        for_each_record_of(&tags, |r| {
            let each: Vec<&[u8]> = match r.unit {
                Unit::Line => vec![r.bytes],
                Unit::File => lines(r.bytes).map(|(_, l)| l).collect(),
            };
            for bytes in each {
                let Ok(hay) = std::str::from_utf8(bytes) else {
                    skipped += 1;
                    continue;
                };
                if hay.len() > 1024 {
                    skipped += 1;
                    continue;
                }
                if hay.is_ascii() {
                    ascii += 1;
                    if ascii % 500 != 0 {
                        continue;
                    }
                } else {
                    non_ascii += 1;
                }
                for (m, re) in &pairs {
                    assert_str_ops_agree(m, re, hay);
                    if !hay.is_ascii()
                        && m.find_iter(hay.as_bytes()).count() != m.find_iter_str(hay).count()
                    {
                        inside += 1;
                    }
                }
            }
        });
        println!(
            "corpus: {non_ascii} non-ASCII lines and 1 in 500 of {ascii} ASCII lines, {skipped} not UTF-8 or over 1 KiB, {inside} line and pattern pairs where the bytes ops gave a match inside a character"
        );
        assert!(non_ascii >= 500, "{non_ascii} non-ASCII lines");
        assert!(inside >= 1000, "{inside} pairs");
    }

    /// Every bytes op against the regex crate's over corpus lines, under a
    /// pattern on each tier and patterns that match empty: `find_iter`,
    /// `split` and `splitn` at each limit, `replacen` and captures. One ASCII
    /// line in 500 goes along, and one non-ASCII line in 20.
    #[test]
    fn ops_agree_with_the_regex_crate_over_the_corpus() {
        use std::collections::BTreeSet;

        use crate::sub::strmatch::shared_tests::corpus::{
            MANIFEST, Unit, for_each_record_of, lines,
        };

        const PATTERNS: &[&str] = &[
            "[ =]",
            "=",
            "[,;|]",
            "src",
            "^<",
            "[0-9]$",
            "user|src|GET",
            r"^(\d)\.(\d)",
            "^(?:GET|POST|HEAD) ",
            "(?i)^(?:get|post|h) ",
            "^(?:1|12|127)",
            "^[0-7]",
            r"(?-u)^\d{4}-\d\d-",
            "^[A-Z]{2,2}[a-z ]",
            r"^(\d)\.(\d)$",
            "^(GET|POST|HEAD)$",
            r"\.(jpg|jpeg|png|gif|ico)$",
            r"(?i)(?:\.gz|log|=)$",
            "(?:0|10|100)$",
            r"\d+",
            r"\s+",
            "a*",
            "x*?",
            r"\b",
            "(?:)",
            "^",
            "$",
            r"(\w+)=(\S*)",
            r"[a-z]*\d*",
            r"([a-z]*)(\d*)",
            r"(\w+)=(\S+)",
        ];
        let pairs: Vec<(StrMatcher, regex::bytes::Regex)> = PATTERNS
            .iter()
            .map(|p| {
                (
                    StrMatcher::new(p).unwrap(),
                    regex::bytes::Regex::new(p).unwrap(),
                )
            })
            .collect();
        let tiers: BTreeSet<String> = pairs.iter().map(|(m, _)| m.tier().to_string()).collect();
        assert_eq!(tiers.len(), 4, "{tiers:?}");
        let tags: BTreeSet<&str> = MANIFEST
            .iter()
            .flat_map(|s| &s.files)
            .flat_map(|f| f.tags.iter().map(String::as_str))
            .collect();
        let tags: Vec<&str> = tags.into_iter().collect();
        let (mut checked, mut seen) = (0_usize, 0_usize);
        for_each_record_of(&tags, |r| {
            let each: Vec<&[u8]> = match r.unit {
                Unit::Line => vec![r.bytes],
                Unit::File => lines(r.bytes).map(|(_, l)| l).collect(),
            };
            for hay in each {
                seen += 1;
                let every = if hay.is_ascii() { 500 } else { 20 };
                if hay.len() > 1024 || seen % every != 0 {
                    continue;
                }
                checked += 1;
                for (m, re) in &pairs {
                    assert_ops_agree(m, re, hay, "<$0>");
                }
            }
        });
        println!("corpus: {checked} of {seen} lines");
        assert!(checked >= 300, "{checked} lines");
    }

    /// Every regex and haystack of the regex crate's test data that the regex
    /// crate reads as `str` and strmatch builds, under every `str` op.
    #[test]
    fn str_ops_agree_with_the_regex_crate_on_its_test_data() {
        use crate::sub::strmatch::shared_tests::corpus::for_each_record;

        let mut cases = 0_usize;
        for_each_record("regex", |r| {
            let doc: toml::Table = std::str::from_utf8(r.bytes).unwrap().parse().unwrap();
            let Some(tests) = doc.get("test").and_then(toml::Value::as_array) else {
                return;
            };
            for case in tests {
                let case = case.as_table().unwrap();
                let (Some(pattern), Some(hay)) = (
                    case.get("regex").and_then(toml::Value::as_str),
                    case.get("haystack").and_then(toml::Value::as_str),
                ) else {
                    continue;
                };
                // A case with any setting past these searches some other way.
                let plain = ["name", "regex", "haystack", "matches", "match-limit"];
                if case.keys().any(|k| !plain.contains(&k.as_str())) || hay.len() > 4096 {
                    continue;
                }
                let (Ok(re), Ok(m)) = (regex::Regex::new(pattern), StrMatcher::new(pattern)) else {
                    continue;
                };
                assert_str_ops_agree(&m, &re, hay);
                cases += 1;
            }
        });
        println!("corpus: {cases} regex test cases");
        assert!(cases >= 300, "{cases} cases");
    }

    #[test]
    fn split_agrees_with_the_consumer_cases() {
        // (pattern, haystack, limit, pieces)
        let rows: &[(&str, &str, Option<usize>, &[&str])] = &[
            (" ", "", None, &[""]),
            (" ", "foo", None, &["foo"]),
            (
                " ",
                "This is a long string.",
                None,
                &["This", "is", "a", "long", "string."],
            ),
            (
                " ",
                "This is a long string",
                Some(2),
                &["This", "is a long string"],
            ),
            (
                "(?i)a",
                "ThisaisAlongAstring.",
                None,
                &["This", "is", "long", "string."],
            ),
            (
                " ",
                "This is a long string.",
                Some(2000),
                &["This", "is", "a", "long", "string."],
            ),
            (" ", "This is a long string.", Some(0), &[]),
            (" ", "\u{2d9}\u{183}u a", None, &["\u{2d9}\u{183}u", "a"]),
            (r",\s*", "a, b,c", None, &["a", "b", "c"]),
            ("[-:.]", "12:30.5", Some(999_999_999), &["12", "30", "5"]),
        ];
        for (pattern, hay, limit, want) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let got: Vec<&[u8]> = limit.map_or_else(
                || m.split(hay.as_bytes()).collect(),
                |n| m.splitn(hay.as_bytes(), n).collect(),
            );
            let want: Vec<&[u8]> = want.iter().map(|w| w.as_bytes()).collect();
            assert_eq!(got, want, "{pattern} on {hay:?} limit {limit:?}");
        }
    }

    /// An inline `(?i)` folds by Unicode, as the regex crate's does, so a
    /// pattern with a letter that folds past ASCII (`ö`, `s` to `ſ`, `k` to the
    /// Kelvin sign) runs on the Regex tier. The builder's fold is ASCII alone.
    #[test]
    fn inline_case_insensitive_folds_as_the_regex_crate_does() {
        // (pattern, tier)
        let rows: &[(&str, Tier)] = &[
            ("(?i)passw\u{f6}rt", Tier::Regex),
            ("(?i)ok", Tier::Regex),
            ("(?i)secret", Tier::Regex),
            ("(?i)stra\u{df}e", Tier::Regex),
            ("(?i:passw\u{f6}rt)=", Tier::Regex),
            ("(?i)\u{e4}", Tier::Regex),
            ("(?i)abc", Tier::LiteralSet),
            ("(?i-u)secret", Tier::LiteralSet),
            ("(?i:mon|tue|wed)", Tier::LiteralSet),
        ];
        let hays: &[&str] = &[
            "MON tUe Wed thu",
            "PASSW\u{d6}RT=hunter2",
            "user passw\u{f6}rt=x Passw\u{f6}rt=y",
            "pa\u{17f}\u{17f}w\u{f6}rt=z",
            "PASSWORT=nope",
            "OK o\u{212a} \u{212a}O",
            "\u{17f}ecret SECRET Secret",
            "STRA\u{1e9e}E stra\u{df}e STRASSE",
            "\u{c4}\u{e4}A",
            "ABC aBc",
        ];
        for (pattern, tier) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let re = regex::bytes::Regex::new(pattern).unwrap();
            assert_eq!(m.tier(), *tier, "{pattern}");
            for hay in hays {
                assert_ops_agree(&m, &re, hay.as_bytes(), "[$0]");
            }
        }
        let ascii = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build("passw\u{f6}rt")
            .unwrap();
        assert!(ascii.is_match("PASSW\u{f6}RT".as_bytes()));
        assert!(!ascii.is_match("PASSW\u{d6}RT".as_bytes()));
        // An inline fold of ASCII letters plans as the builder's fold does.
        // (inline, plain)
        let pairs = [
            ("(?i-u)secret", "secret"),
            ("(?i)abc", "abc"),
            ("(?i:mon|tue|wed)", "mon|tue|wed"),
        ];
        for (inline, plain) in pairs {
            let m = StrMatcher::new(inline).unwrap();
            let option = StrMatcher::builder()
                .ascii_case_insensitive(true)
                .build(plain)
                .unwrap();
            assert_eq!(m.tier(), option.tier(), "{inline}");
            assert_eq!(m.reason(), option.reason(), "{inline}");
            for hay in hays {
                let hay = hay.as_bytes();
                let got: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
                let want: Vec<(usize, usize)> =
                    option.find_iter(hay).map(|g| (g.start, g.end)).collect();
                assert_eq!(got, want, "{inline} on {:?}", String::from_utf8_lossy(hay));
            }
        }
    }

    #[test]
    fn ascii_classes_read_digits_words_and_spaces_as_ascii() {
        // (pattern, haystack, match with Unicode classes, match with ASCII classes)
        let rows: &[(&str, &str, bool, bool)] = &[
            (r"\d", "\u{663}", true, false),
            (r"\d", "7", true, true),
            (r"\w+", "\u{e9}", true, false),
            (r"\s", "\u{a0}", true, false),
            (r"\s", "\x0B", true, true),
            (r"[\d.]", "\u{663}", true, false),
            (r"\D", "\u{663}", false, true),
            (r"[^\d]", "\u{663}", false, true),
            (r"\\d", r"\d", true, true),
            (r"[]\d]", "]", true, true),
            (r"(?i-x)\w", "Z", true, true),
        ];
        for (pattern, hay, unicode, ascii) in rows {
            let u = StrMatcher::new(pattern).unwrap();
            let a = StrMatcher::builder()
                .ascii_classes(true)
                .build(pattern)
                .unwrap();
            assert_eq!(
                (u.is_match(hay.as_bytes()), a.is_match(hay.as_bytes())),
                (*unicode, *ascii),
                "{pattern} on {hay:?}"
            );
        }
        let err = StrMatcher::builder()
            .ascii_classes(true)
            .build(r"(?x) \d # x")
            .unwrap_err();
        assert!(matches!(err, BuildError::Dialect { .. }), "{err:?}");
        // An ASCII class can bring a pattern down to the literal tier.
        let digit = StrMatcher::builder()
            .ascii_classes(true)
            .build(r"\d")
            .unwrap();
        assert_eq!(digit.tier(), Tier::LiteralSet);
    }

    fn java(pattern: &str, case_insensitive: bool) -> StrMatcher {
        StrMatcher::builder()
            .java_line_end(true)
            .ascii_case_insensitive(case_insensitive)
            .build(pattern)
            .unwrap()
    }

    /// `hay` with each match in `matches` wrapped in `<` and `>`, and with
    /// only the first `limit` wrapped when it isn't 0.
    fn wrapped(hay: &[u8], matches: &[(usize, usize)], limit: usize) -> Vec<u8> {
        let take = if limit == 0 { matches.len() } else { limit };
        let (mut out, mut last) = (Vec::new(), 0);
        for &(start, end) in matches.iter().take(take) {
            out.extend_from_slice(&hay[last..start]);
            out.push(b'<');
            out.extend_from_slice(&hay[start..end]);
            out.push(b'>');
            last = end;
        }
        out.extend_from_slice(&hay[last..]);
        out
    }

    /// The pieces between `matches`, at most `limit` of them, the last
    /// holding the rest of `hay`.
    fn pieces<'h>(hay: &'h [u8], matches: &[(usize, usize)], limit: usize) -> Vec<&'h [u8]> {
        if limit == 0 {
            return Vec::new();
        }
        let (mut out, mut last) = (Vec::new(), 0);
        for &(start, end) in matches.iter().take(limit - 1) {
            out.push(&hay[last..start]);
            last = end;
        }
        out.push(&hay[last..]);
        out
    }

    /// Every op on `m` reads `hay` as having `want`'s matches, in order.
    fn assert_every_op_finds(m: &StrMatcher, hay: &[u8], want: &[(usize, usize)], label: &str) {
        let found: Vec<(usize, usize)> = m.find_iter(hay).map(|g| (g.start, g.end)).collect();
        assert_eq!(found, want, "find_iter {label}");
        assert_eq!(
            m.find(hay).map(|g| (g.start, g.end)),
            want.first().copied(),
            "find {label}"
        );
        assert_eq!(m.is_match(hay), !want.is_empty(), "is_match {label}");
        let groups: Vec<(usize, usize)> = m
            .captures_iter(hay)
            .filter_map(|c| c.get(0).map(|g| (g.start, g.end)))
            .collect();
        assert_eq!(groups, want, "captures_iter {label}");
        // `$9` names no group, so it writes nothing and sends the replace
        // through the capture engine.
        for template in ["<$0>", "<$0$9>"] {
            let rep = m.replacement(template, ReplaceSyntax::Java);
            for limit in 0..3 {
                assert_eq!(
                    m.replacen(hay, limit, &rep).as_ref(),
                    wrapped(hay, want, limit),
                    "replacen {limit} {template} {label}"
                );
            }
        }
        for limit in 0..4 {
            let got: Vec<&[u8]> = m.splitn(hay, limit).collect();
            assert_eq!(got, pieces(hay, want, limit), "splitn {limit} {label}");
        }
        let got: Vec<&[u8]> = m.split(hay).collect();
        assert_eq!(got, pieces(hay, want, usize::MAX), "split {label}");
    }

    /// Java's matches with the regex crate's rule applied: an empty match
    /// where the last one ended is skipped.
    fn regex_crate_rule(java: &[(usize, usize)]) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = Vec::new();
        for &(start, end) in java {
            if start == end && out.last().is_some_and(|last| last.1 == start) {
                continue;
            }
            out.push((start, end));
        }
        out
    }

    #[test]
    fn java_line_end_reads_dollar_as_java_does() {
        use Tier::{Byte, Literal, LiteralSet, Regex};
        // (pattern, tier, haystack, Java's matches in order), read from the
        // Pattern docs and its `$` rules: none of these was run on a JVM.
        let rows: &[(&str, Tier, &str, &[(usize, usize)])] = &[
            (r"\d+$", Byte, "12\n", &[(0, 2)]),
            (r"\d+$", Byte, "12\r\n", &[(0, 2)]),
            (r"\d+$", Byte, "12\r", &[(0, 2)]),
            (r"\d+$", Byte, "12\n\n", &[]),
            (r"\d+$", Byte, "12\r\r", &[]),
            (r"\d+$", Byte, "12\u{2028}", &[(0, 2)]),
            (r"\d+$", Byte, "12\u{2029}", &[(0, 2)]),
            (r"\d+$", Byte, "12\u{85}", &[(0, 2)]),
            (r"\d+$", Byte, "12", &[(0, 2)]),
            (r"\d+$", Byte, "1\n2", &[(2, 3)]),
            ("$", Regex, "", &[(0, 0)]),
            ("$", Regex, "a", &[(1, 1)]),
            ("$", Regex, "a\n", &[(1, 1), (2, 2)]),
            ("$", Regex, "a\r\n", &[(1, 1), (3, 3)]),
            ("^$", Regex, "\n", &[(0, 0)]),
            ("^$", Regex, "\r\n", &[(0, 0)]),
            ("^$", Regex, "\n\n", &[]),
            ("^$", Regex, "", &[(0, 0)]),
            ("a$|b", Regex, "b\n", &[(0, 1)]),
            ("a$|b", Regex, "a\n", &[(0, 1)]),
            ("a$|b", Regex, "ba\n", &[(0, 1), (1, 2)]),
            // Greedy takes the terminator and `$` holds at the end, lazy
            // stops where `$` first holds, which is never between \r and \n.
            (r"\s+$", Byte, "a \n", &[(1, 3)]),
            (r"\s+?$", Byte, "a \n", &[(1, 2), (2, 3)]),
            (r"\s+?$", Byte, "a\r\n", &[(1, 3)]),
            (r"\s+?$", Byte, "a \r\n", &[(1, 2), (2, 4)]),
            (r"\s+$", Byte, "a \r\n", &[(1, 4)]),
            (".*$", Regex, "ab\n", &[(0, 2), (2, 2), (3, 3)]),
            (r"\.log$", Literal, "x.log\n", &[(1, 5)]),
            (r"\.log$", Literal, "x.log\r\n", &[(1, 5)]),
            (r"\.log$", Literal, "x.log\u{2029}", &[(1, 5)]),
            (r"\.log$", Literal, "x.log\n\n", &[]),
            (r"\.log$", Literal, "x.log", &[(1, 5)]),
            ("\n$", Byte, "a\n\n", &[(1, 2), (2, 3)]),
            ("\r$", Byte, "a\r\n", &[]),
            ("^foo$", Literal, "foo\n", &[(0, 3)]),
            ("^foo$", Literal, "foo\r\n", &[(0, 3)]),
            ("^foo$", Literal, "foo\n\n", &[]),
            ("^foo$", Literal, "foo", &[(0, 3)]),
            ("(?:foo|bar)$", LiteralSet, "xbar\n", &[(1, 4)]),
            ("(?:a|a\n)$", LiteralSet, "a\n", &[(0, 1)]),
            ("(?:a\n|a)$", LiteralSet, "a\n", &[(0, 2)]),
            ("^(?:foo|bar)$", LiteralSet, "bar\r", &[(0, 3)]),
        ];
        for (pattern, tier, hay, java_matches) in rows {
            let want = regex_crate_rule(java_matches);
            for ci in [false, true] {
                let m = java(pattern, ci);
                let label = format!("{pattern:?} ci {ci} on {hay:?} ({})", m.tier());
                if !ci {
                    assert_eq!(m.tier(), *tier, "{label}");
                }
                assert_every_op_finds(&m, hay.as_bytes(), &want, &label);
                // With Java's iteration too, every match Java reports.
                let m = StrMatcher::builder()
                    .java_line_end(true)
                    .java_empty_matches(true)
                    .ascii_case_insensitive(ci)
                    .build(pattern)
                    .unwrap();
                assert_every_op_finds(&m, hay.as_bytes(), java_matches, &label);
            }
        }
        let dollar = java("$", false);
        let x = dollar.replacement("X", ReplaceSyntax::Java);
        assert_eq!(dollar.replace_all(b"a\n", &x).as_ref(), b"aX\nX");
        // Off, `$` is the end only, and `\z` is the end whatever the option.
        assert!(!StrMatcher::new(r"\d+$").unwrap().is_match(b"12\n"));
        assert!(!java(r"\d+\z", false).is_match(b"12\n"));
        let ascii = StrMatcher::builder()
            .java_line_end(true)
            .ascii_classes(true)
            .build(r"\d+$")
            .unwrap();
        assert!(ascii.is_match(b"12\n") && !ascii.is_match("\u{663}\n".as_bytes()));
    }

    #[test]
    fn java_line_end_groups_end_before_the_terminator() {
        // (pattern, haystack, first match's groups)
        let rows: &[(&str, &str, GroupSpans)] = &[
            (r"(\d+)$", "12\n", &[Some((0, 2)), Some((0, 2))]),
            (r"(\d+$)", "12\r\n", &[Some((0, 2)), Some((0, 2))]),
            (
                r"^(\w+) (.*)$",
                "WARN disk\r\n",
                &[Some((0, 9)), Some((0, 4)), Some((5, 9))],
            ),
            ("(a)$()", "a\n", &[Some((0, 1)), Some((0, 1)), Some((1, 1))]),
            ("(a$)|(b)", "b\n", &[Some((0, 1)), None, Some((0, 1))]),
            (r"(\s+?)$", "a \n", &[Some((1, 2)), Some((1, 2))]),
            (r"(\s+)$", "a \n", &[Some((1, 3)), Some((1, 3))]),
            ("(foo)$", "foo\n", &[Some((0, 3)), Some((0, 3))]),
            ("^(foo|bar)$", "bar\u{85}", &[Some((0, 3)), Some((0, 3))]),
            (r"(\d+)$", "12", &[Some((0, 2)), Some((0, 2))]),
        ];
        for (pattern, hay, want) in rows {
            let m = java(pattern, false);
            let caps = m.captures(hay.as_bytes()).unwrap();
            assert_eq!(caps.group_len(), want.len(), "{pattern}");
            assert_eq!(
                &first_groups(&caps),
                want,
                "{pattern} on {hay:?} ({})",
                m.tier()
            );
            assert_eq!(
                caps.get(want.len()),
                None,
                "{pattern}: the marker stays hidden"
            );
        }
        let m = java(r"(?P<n>\d+)$", false);
        assert_eq!(m.group_len(), 2);
        let mut caps = m.create_captures();
        assert!(m.captures_into(b"7\n", &mut caps));
        assert_eq!(caps.name("n").map(|g| (g.start, g.end)), Some((0, 1)));
        assert!(!m.captures_into(b"7\n\n", &mut caps));
        assert!(m.captures_into(b"x 42", &mut caps));
        assert_eq!(caps.name("n").map(|g| (g.start, g.end)), Some((2, 4)));
        let rep = m.replacement("[$n]", ReplaceSyntax::Rust);
        assert_eq!(m.replace_all(b"12\r\n", &rep).as_ref(), b"[12]\r\n");
        // Room from a matcher with the same slot count but more groups is replaced.
        let mut other = StrMatcher::new(r"(a)(b)").unwrap().create_captures();
        assert!(m.captures_into(b"5\n", &mut other));
        assert_eq!(other.group_len(), 2);
    }

    #[test]
    fn java_line_end_refuses_what_it_cant_read() {
        // Multi-line, or with more pattern after the `$` that reads on.
        for pattern in [
            r"(?m)\d+$",
            "a$\n",
            r"\d+$\s*",
            "(?:a$)+",
            r"a$\b",
            r"a$\z",
            "(?:x|$)y",
        ] {
            let err = StrMatcher::builder()
                .java_line_end(true)
                .build(pattern)
                .unwrap_err();
            let BuildError::Dialect { hint, .. } = &err else {
                panic!("{pattern}: {err:?}");
            };
            assert!(err.to_string().ends_with(hint), "{pattern}: {err}");
        }
        // Built as without the option: no `$`, only `\z`, or a `$` that's text.
        for pattern in ["foo", r"\d+\z", r"\$", "[$]", r"\d+", r"(?m)^a"] {
            let plain = StrMatcher::new(pattern).unwrap();
            let m = java(pattern, false);
            assert!(
                !matches!(
                    m.plan,
                    crate::sub::strmatch::strmatch::plan::Plan::LineEnd(_)
                ),
                "{pattern}"
            );
            assert_eq!(
                (m.tier(), m.reason()),
                (plain.tier(), plain.reason()),
                "{pattern}"
            );
        }
    }

    #[test]
    fn java_line_end_holds_in_a_set() {
        let set = StrMatcher::builder()
            .java_line_end(true)
            .build_set([r"\d+$", "foo", "^x$"])
            .unwrap();
        let hits: Vec<(usize, usize, usize)> = set
            .find_iter(b"foo 12\n")
            .map(|m| (m.start, m.end, m.index))
            .collect();
        assert_eq!(hits, [(0, 3, 1), (4, 6, 0)]);
        let first = set.find(b"x\r\n");
        assert_eq!(first.map(|m| (m.start, m.end, m.index)), Some((0, 1, 2)));
        assert!(!set.is_match(b"12\n\n"));
    }

    /// The builder a caller reading Java regexes uses, ASCII classes aside.
    fn java_all(pattern: &str, case_insensitive: bool) -> StrMatcher {
        StrMatcher::builder()
            .java_line_end(true)
            .java_dot(true)
            .java_empty_matches(true)
            .ascii_case_insensitive(case_insensitive)
            .build(pattern)
            .unwrap()
    }

    #[test]
    fn java_dot_leaves_out_every_line_terminator() {
        // (pattern, haystack, Java's matches, the default's matches). Java's
        // are read from the Pattern docs on line terminators and DOTALL, and
        // none was run on a JVM. The `(?-u)` row is grippo's own reading,
        // as Java has no byte mode.
        type Row = (
            &'static str,
            &'static str,
            &'static [(usize, usize)],
            &'static [(usize, usize)],
        );
        let rows: &[Row] = &[
            (".*$", "ab\r", &[(0, 2), (2, 2), (3, 3)], &[(0, 3)]),
            ("a.b", "a\rb", &[], &[(0, 3)]),
            ("a.b", "a\u{85}b", &[], &[(0, 4)]),
            ("a.b", "a\u{2028}b", &[], &[(0, 5)]),
            ("a.b", "a\u{2029}b", &[], &[(0, 5)]),
            ("a.b", "a\nb", &[], &[]),
            ("a.b", "a\u{e9}b", &[(0, 4)], &[(0, 4)]),
            ("a..b", "a\r\nb", &[], &[]),
            ("(?s)a.b", "a\rb", &[(0, 3)], &[(0, 3)]),
            ("(?s)a.b", "a\nb", &[(0, 3)], &[(0, 3)]),
            ("(?s:a.)b.", "a\rb\r", &[], &[(0, 4)]),
            ("(?s:a.)b.", "a\rbx", &[(0, 4)], &[(0, 4)]),
            ("(?s)(?-s:.)", "\r", &[], &[(0, 1)]),
            ("(?:(?s).).", "\r\r", &[], &[(0, 2)]),
            ("(?:(?s).).", "\r\n", &[], &[]),
            (".+", "ab\r\ncd", &[(0, 2), (4, 6)], &[(0, 3), (4, 6)]),
            ("[.]", "\r.", &[(1, 2)], &[(1, 2)]),
            (r"\.", "\r.", &[(1, 2)], &[(1, 2)]),
            ("(?i)A.B", "a\u{2028}b", &[], &[(0, 5)]),
            ("(?-u)a.b", "a\rb", &[], &[(0, 3)]),
        ];
        for (pattern, hay, java_matches, default) in rows {
            for ci in [false, true] {
                let label = format!("{pattern:?} ci {ci} on {hay:?}");
                let m = java_all(pattern, ci);
                assert_every_op_finds(&m, hay.as_bytes(), java_matches, &label);
                let m = StrMatcher::builder()
                    .ascii_case_insensitive(ci)
                    .build(pattern)
                    .unwrap();
                assert_every_op_finds(&m, hay.as_bytes(), default, &label);
            }
        }
        // Groups stop where Java's `.` does.
        let m = java_all("(.)(.)", false);
        let caps = m.captures(b"a\rbc").unwrap();
        assert_eq!(
            first_groups(&caps),
            [Some((2, 4)), Some((2, 3)), Some((3, 4))]
        );
        // A pattern with no `.` builds as it would without the option.
        for pattern in ["foo", r"\.", "[.]", "a|b"] {
            let plain = StrMatcher::new(pattern).unwrap();
            let m = StrMatcher::builder().java_dot(true).build(pattern).unwrap();
            assert_eq!(
                (m.tier(), m.reason()),
                (plain.tier(), plain.reason()),
                "{pattern}"
            );
        }
    }

    /// The text of group `group` in each match of `m` on `hay`.
    fn group_texts(m: &StrMatcher, hay: &[u8], group: usize) -> Vec<Vec<u8>> {
        m.captures_iter(hay)
            .filter_map(|c| c.get(group).map(|g| hay[g.start..g.end].to_vec()))
            .collect()
    }

    #[test]
    fn crlf_reads_windows_text_as_its_lf_twin() {
        use crate::sub::strmatch::shared_tests::windows_text::{CRLF_MIXED, event_4688, lab};
        // Event 4688's account lines, from the attack_data corpus.
        let (crlf_text, lf_text) = event_4688();
        let pattern = r"(?m)^\t(?:Account Name|Account Domain):\t+(.*)$";
        let on = StrMatcher::builder().crlf(true).build(pattern).unwrap();
        let off = StrMatcher::new(pattern).unwrap();
        let lf_values = group_texts(&on, &lf_text, 1);
        assert!(lf_values.len() >= 4, "{lf_values:?}");
        assert_eq!(group_texts(&on, &crlf_text, 1), lf_values, "crlf on");
        assert_eq!(group_texts(&off, &lf_text, 1), lf_values, "LF twin, off");
        let kept = group_texts(&off, &crlf_text, 1);
        let with_cr: Vec<Vec<u8>> = lf_values.iter().map(|v| [v, &b"\r"[..]].concat()).collect();
        assert_eq!(kept, with_cr, "off keeps each value's \\r");
        // CRLF, LF and a lone CR in one file: a lone CR ends a line too.
        let words = r"(?m)^(\w+ \w+)$";
        let on = StrMatcher::builder().crlf(true).build(words).unwrap();
        let off = StrMatcher::new(words).unwrap();
        let line = |t: &[u8]| t.to_vec();
        assert_eq!(
            group_texts(&on, CRLF_MIXED, 1),
            [
                line(b"crlf one"),
                line(b"lf two"),
                line(b"cr three"),
                line(b"crlf four")
            ]
        );
        assert_eq!(group_texts(&off, CRLF_MIXED, 1), [line(b"lf two")]);
        for (image, bytes) in lab("crlf_mixed.txt") {
            assert_eq!(bytes, CRLF_MIXED, "{image}");
        }
    }

    #[test]
    fn crlf_changes_the_dot_and_the_multi_line_anchors_only() {
        // (pattern, haystack, matches with crlf, matches without).
        type Row = (
            &'static str,
            &'static str,
            &'static [(usize, usize)],
            &'static [(usize, usize)],
        );
        let rows: &[Row] = &[
            ("a.b", "a\rb", &[], &[(0, 3)]),
            ("a.b", "a\nb", &[], &[]),
            ("a..b", "a\r\nb", &[], &[]),
            ("a.b", "a\u{85}b", &[(0, 4)], &[(0, 4)]),
            ("(?s)a.b", "a\rb", &[(0, 3)], &[(0, 3)]),
            ("(?-u)a.b", "a\rb", &[], &[(0, 3)]),
            ("(?m)^b$", "a\r\nb\r\nc", &[(3, 4)], &[]),
            // The empty line between two CRLF pairs, and no hold between a `\r` and its `\n`.
            ("(?m)^$", "a\r\n\r\nb", &[(3, 3)], &[]),
            ("(?m)^x$", "x\rx", &[(0, 1), (2, 3)], &[]),
            ("(?m)^x$", "x\nx", &[(0, 1), (2, 3)], &[(0, 1), (2, 3)]),
            // No `.` and no multi-line anchor: the same either way.
            ("foo", "a foo\r\n", &[(2, 5)], &[(2, 5)]),
            (r"\d+$", "12", &[(0, 2)], &[(0, 2)]),
            (r"\d+$", "12\r\n", &[], &[]),
        ];
        for (pattern, hay, on, off) in rows {
            let label = format!("{pattern:?} on {hay:?}");
            let m = StrMatcher::builder().crlf(true).build(pattern).unwrap();
            assert_every_op_finds(&m, hay.as_bytes(), on, &format!("crlf {label}"));
            let m = StrMatcher::new(pattern).unwrap();
            assert_every_op_finds(&m, hay.as_bytes(), off, &format!("default {label}"));
        }
        // With the Java readings, `.` also leaves out Java's terminators and
        // `$` holds before a final CRLF.
        let java = |pattern: &str| {
            StrMatcher::builder()
                .crlf(true)
                .java_dot(true)
                .java_line_end(true)
                .build(pattern)
                .unwrap()
        };
        assert!(!java("a.b").is_match("a\u{85}b".as_bytes()));
        assert_eq!(
            java(r"\d+$").find(b"12\r\n").map(|g| (g.start, g.end)),
            Some((0, 2))
        );
        // A pattern with neither builds on the tier it would without the option.
        for pattern in ["foo", r"\.", "[.]", "a|b", "^foo$"] {
            let plain = StrMatcher::new(pattern).unwrap();
            let m = StrMatcher::builder().crlf(true).build(pattern).unwrap();
            assert_eq!((m.tier(), m.reason()), (plain.tier(), plain.reason()));
        }
    }

    #[test]
    fn java_empty_matches_iterate_as_matcher_find() {
        // (pattern, haystack, Java's matches, the default's matches). Java's
        // are read from the Matcher.find docs, which resume at the last end
        // and one character on after an empty match: none was run on a JVM.
        type Row = (
            &'static str,
            &'static str,
            &'static [(usize, usize)],
            &'static [(usize, usize)],
        );
        let rows: &[Row] = &[
            (".*", "ab\n", &[(0, 2), (2, 2), (3, 3)], &[(0, 2), (3, 3)]),
            (
                r"\s*",
                "a 1",
                &[(0, 0), (1, 2), (2, 2), (3, 3)],
                &[(0, 0), (1, 2), (3, 3)],
            ),
            (r"\d*", "12x", &[(0, 2), (2, 2), (3, 3)], &[(0, 2), (3, 3)]),
            (
                "a*",
                "baaac",
                &[(0, 0), (1, 4), (4, 4), (5, 5)],
                &[(0, 0), (1, 4), (5, 5)],
            ),
            ("x*", "\u{e9}", &[(0, 0), (2, 2)], &[(0, 0), (1, 1), (2, 2)]),
            ("x*", "", &[(0, 0)], &[(0, 0)]),
            (
                r"\b",
                "ab cd",
                &[(0, 0), (2, 2), (3, 3), (5, 5)],
                &[(0, 0), (2, 2), (3, 3), (5, 5)],
            ),
            ("a|", "ab", &[(0, 1), (1, 1), (2, 2)], &[(0, 1), (2, 2)]),
            ("(?:ab|b|)$", "ab", &[(0, 2), (2, 2)], &[(0, 2)]),
            ("(a)|()", "ab", &[(0, 1), (1, 1), (2, 2)], &[(0, 1), (2, 2)]),
            ("^a*", "aab", &[(0, 2)], &[(0, 2)]),
            ("a+", "aab", &[(0, 2)], &[(0, 2)]),
        ];
        for (pattern, hay, java_matches, default) in rows {
            for ci in [false, true] {
                let label = format!("{pattern:?} ci {ci} on {hay:?}");
                let java = StrMatcher::builder()
                    .java_empty_matches(true)
                    .ascii_case_insensitive(ci)
                    .build(pattern)
                    .unwrap();
                assert_every_op_finds(&java, hay.as_bytes(), java_matches, &label);
                let plain = StrMatcher::builder()
                    .ascii_case_insensitive(ci)
                    .build(pattern)
                    .unwrap();
                assert_every_op_finds(&plain, hay.as_bytes(), default, &label);
                let re = regex::bytes::Regex::new(pattern).unwrap();
                let want: Vec<(usize, usize)> = re
                    .find_iter(hay.as_bytes())
                    .map(|g| (g.start(), g.end()))
                    .collect();
                assert_eq!(&want, default, "the regex crate {label}");
            }
        }
        for (pattern, hay, java, default) in [
            (".*", "ab\n", "XX\nX", "X\nX"),
            (r"\s*", "a 1", "XaXX1X", "XaX1X"),
            (r"\d*", "12x", "XXxX", "XxX"),
        ] {
            for (m, want) in [
                (java_all(pattern, false), java),
                (StrMatcher::new(pattern).unwrap(), default),
            ] {
                let x = m.replacement("X", ReplaceSyntax::Java);
                assert_eq!(
                    m.replace_all(hay.as_bytes(), &x).as_ref(),
                    want.as_bytes(),
                    "{pattern}"
                );
            }
        }
        // A pattern that can't match empty keeps the regex crate's iteration.
        for pattern in ["a+", "foo", r"\d", "(?:ab|b)$"] {
            let m = StrMatcher::builder()
                .java_empty_matches(true)
                .build(pattern)
                .unwrap();
            assert!(!m.java_empty, "{pattern}");
        }
        // The merged automaton of a set keeps a pattern that can match empty out.
        let set = StrMatcher::builder()
            .java_empty_matches(true)
            .build_set(["a|", "b"])
            .unwrap();
        let hits: Vec<(usize, usize, usize)> = set
            .find_iter(b"ab")
            .map(|m| (m.start, m.end, m.index))
            .collect();
        assert_eq!(hits, [(0, 1, 0), (1, 1, 0), (1, 2, 1), (2, 2, 0)]);
    }

    #[test]
    fn lookaround_without_backtracking_fails_with_a_hint() {
        for pattern in [r"(?<!\d)\d{4}(?!\d)", r"(a)\1", "foo(?=bar)"] {
            let err = StrMatcher::new(pattern).unwrap_err();
            assert!(
                matches!(err, BuildError::Syntax { .. }),
                "{pattern}: {err:?}"
            );
            assert!(err.to_string().contains("backtracking"), "{pattern}: {err}");
        }
        let err = StrMatcher::new("(unclosed").unwrap_err();
        assert!(!err.to_string().contains("backtracking"), "{err}");
    }

    #[test]
    fn case_insensitive_groups_fold_ascii_on_every_tier() {
        // (pattern, haystack, first match's groups)
        let rows: &[(&str, &str, GroupSpans)] = &[
            ("(foo)", "xFOO", &[Some((1, 4)), Some((1, 4))]),
            ("(fo|ba)r", "BAR", &[Some((0, 3)), Some((0, 2))]),
            (r"(\w+)X", "abx", &[Some((0, 3)), Some((0, 2))]),
            (r"\bfoo\b", "a FoO b", &[Some((2, 5))]),
        ];
        for (pattern, hay, want) in rows {
            let m = StrMatcher::builder()
                .ascii_case_insensitive(true)
                .build(pattern)
                .unwrap();
            let caps = m.captures(hay.as_bytes()).unwrap();
            assert_eq!(
                &first_groups(&caps),
                want,
                "{pattern} on {hay:?} ({})",
                m.tier()
            );
        }
        // ASCII folding only: the Kelvin sign is not `k` on any tier.
        for pattern in ["k", "(k)", r"k\b"] {
            let m = StrMatcher::builder()
                .ascii_case_insensitive(true)
                .build(pattern)
                .unwrap();
            assert!(
                !m.is_match("\u{212a}".as_bytes()),
                "{pattern} ({})",
                m.tier()
            );
            assert!(m.is_match(b"K"), "{pattern} ({})", m.tier());
        }
    }

    /// Patterns from the file `var` names, the first tab-separated column of
    /// each line. `None` when `var` is unset, and the shipped set is skipped.
    fn env_patterns(var: &str) -> Option<Vec<String>> {
        let path = std::env::var_os(var)?;
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{var}: {e}"));
        let patterns: Vec<String> = text
            .lines()
            .filter_map(|l| l.split('\t').next())
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        assert!(!patterns.is_empty(), "{var} names a file with no patterns");
        Some(patterns)
    }

    const LOOKAROUND: [&str; 4] = ["(?<!", "(?<=", "(?!", "(?="];

    /// Java-dialect pattern forms: ASCII classes inside and outside a
    /// class, nested groups, inline flags, escaped backslashes and quotes,
    /// lookaround, and one that parses on no engine.
    const JAVA_SHAPES: [&str; 17] = [
        r"\d{2}:\d{2}(?::\d{2})?(?:[.,]\d{1,6})?",
        r"[+-]?(?:\d+\.\d*|\.\d+)",
        r"\b\w+\b",
        "(?i:mon|tue|wed)(?:day)?",
        r"<\d{1,3}>",
        r"\\{2,}",
        r"[\x21-\x2f\x3a-\x7e]+",
        r"[!#-/:-\\\]-~]+",
        "(?:[0-9a-f]{1,4}:){1,7}[0-9a-f]{1,4}",
        r"(?:/[\w.%-]*)+",
        r#""(?:[^"\\]|\\.)*""#,
        r"[\s,]+",
        r"(\d+)-(\d+)",
        r"(?<![\w.])\d+(?![\w.])",
        r"(?<=id=)\w+",
        r"\S+(?=\s*$)",
        "(open",
    ];

    /// Regex-crate pattern forms: named groups, anchors, a nested
    /// repetition, escapes, and one that doesn't parse.
    const RUST_SHAPES: [&str; 13] = [
        "^0*(?P<num>[0-9]+)",
        "[/_ ]",
        " {2,}",
        "(?<tz>[A-Z]{3,4}+)$",
        r"\.$",
        r"\n",
        r";\s*",
        r"\s",
        r"^(?P<key>\w+)=(?P<val>.*)$",
        r"^\d+(\.\d+){3}$",
        r".*\.(?P<ext>[a-z0-9]+)$",
        r#"^"?(\d{4}|\d+",)"#,
        "[open",
    ];

    /// A Java-dialect pattern builds with ASCII classes, or fails to parse
    /// because it needs backtracking or no regex crate reads it. Returns
    /// whether it built.
    fn java_pattern_builds(pattern: &str) -> bool {
        match StrMatcher::builder().ascii_classes(true).build(pattern) {
            Ok(m) => {
                let hay = b"10-20 a fe80::1 <13> id=x \\\\ \"q\"";
                let out = m.replace_all(hay, &m.replacement("<$0>", ReplaceSyntax::Java));
                assert!(out.len() >= hay.len(), "{pattern}");
                true
            }
            Err(BuildError::Syntax { .. })
                if LOOKAROUND.iter().any(|l| pattern.contains(l))
                    || regex::bytes::Regex::new(pattern).is_err() =>
            {
                false
            }
            Err(e) => panic!("{pattern}: {e}"),
        }
    }

    /// A regex-crate pattern builds and every op agrees with the regex crate,
    /// or both refuse it. Returns whether it built.
    fn rust_pattern_agrees(pattern: &str) -> bool {
        let hays: [&[u8]; 8] = [
            b"000443",
            b"a; b",
            b"x EST",
            b"x.tar.gz",
            b"k=v",
            b"10.0.0.1",
            b"a  b\nc",
            b"2026 x",
        ];
        let re = regex::bytes::Regex::new(pattern);
        match StrMatcher::new(pattern) {
            Ok(m) => {
                let re = re.unwrap();
                for hay in hays {
                    assert_ops_agree(&m, &re, hay, "[$1]");
                }
                true
            }
            Err(BuildError::Syntax { .. }) => {
                assert!(re.is_err(), "{pattern}");
                false
            }
            Err(e) => panic!("{pattern}: {e}"),
        }
    }

    #[test]
    fn java_dialect_patterns_build_or_say_why() {
        let built = JAVA_SHAPES
            .iter()
            .filter(|p| java_pattern_builds(p))
            .count();
        assert_eq!(built, JAVA_SHAPES.len() - 4);
        // A shipped set, kept outside the repo.
        for pattern in env_patterns("GRIPPO_STRMATCH_JAVA_PATTERNS").unwrap_or_default() {
            java_pattern_builds(&pattern);
        }
    }

    #[test]
    fn rust_dialect_patterns_build_or_say_why() {
        let built = RUST_SHAPES
            .iter()
            .filter(|p| rust_pattern_agrees(p))
            .count();
        assert_eq!(built, RUST_SHAPES.len() - 1);
        for pattern in env_patterns("GRIPPO_STRMATCH_RUST_PATTERNS").unwrap_or_default() {
            rust_pattern_agrees(&pattern);
        }
    }

    fn fragment() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec![
            "foo",
            "(foo)",
            "(?P<n>ab)c",
            "(a|b)",
            "x(y)z",
            r"(\d+)",
            r"(\w+)@(\w+)",
            "a*",
            "(a)|(b)",
            "()",
            "(foo|bar)baz",
            "^(ab)",
            "(ab)$",
            "[ab]",
            "(\u{e9})",
            r"(?-u:\xff)",
            r"\s+",
            "(a?)",
            "b",
            "(?i)(ab)",
            r"\b",
            "(?:a|ab)",
            "$",
            "^(?:a|b)",
            "(?:a|ab)$",
        ])
    }

    fn pattern() -> impl Strategy<Value = String> {
        prop::collection::vec(fragment(), 1..4)
            .prop_map(|parts| parts.concat())
            .prop_filter("a group name used once", |p| {
                p.matches("(?P<n>").count() < 2
            })
    }

    fn haystack() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop::sample::select(vec![
            &b"a"[..],
            b"b",
            b"ab",
            b"foo",
            b"bar",
            b"baz",
            b"x",
            b"y",
            b"z",
            "\u{e9}".as_bytes(),
            b"\xff",
            b" ",
            b"  ",
            b"1",
            b"23",
            b"@",
            b"AB",
            b"\n",
            b"c",
        ]);
        prop::collection::vec(piece, 0..9).prop_map(|parts| parts.concat())
    }

    fn template() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec![
            "-", "$1", "${1}x", "$0", "$$", "$n", "${n}", "[$2]", "$1$1", "", r"\",
        ])
    }

    fn ascii_atom() -> impl Strategy<Value = (&'static str, &'static str)> {
        prop::sample::select(vec![
            (r"\d", "[0-9]"),
            (r"\D", "[^0-9]"),
            (r"\w", "[0-9A-Za-z_]"),
            (r"\W", "[^0-9A-Za-z_]"),
            (r"\s", r"[\t\n\x0B\x0C\r ]"),
            (r"\S", r"[^\t\n\x0B\x0C\r ]"),
            (r"[\d.]", "[0-9.]"),
            (r"[^\w]", "[^0-9A-Za-z_]"),
            (r"[a\s]", r"[a\t\n\x0B\x0C\r ]"),
            (r"[\D]", "[[^0-9]]"),
            ("a", "a"),
            (r"\\d", r"\\d"),
            (r"[]\d]", "[]0-9]"),
            ("(x)", "(x)"),
        ])
    }

    /// Java's `.` without DOTALL, written out.
    const JAVA_DOT: &str = r"[^\n\r\x{85}\x{2028}\x{2029}]";

    /// A pattern piece with `.`, and the same piece with each `.` that leaves
    /// out Java's terminators written as `%`.
    fn dot_piece() -> impl Strategy<Value = (&'static str, &'static str)> {
        prop::sample::select(vec![
            (".", "%"),
            ("(?s:.)", "(?s:.)"),
            ("(?-s:.)", "%"),
            ("(.)", "(%)"),
            (".*", "%*"),
            (".+?", "%+?"),
            ("a", "a"),
            ("[.]", "[.]"),
            (r"\.", r"\."),
            ("(?:.|b)", "(?:%|b)"),
            ("(?:(?s).b)", "(?:(?s:.)b)"),
            ("(?s:a(?-s:.))", "(?s:a%)"),
            ("(.)?", "(%)?"),
            ("\r", "\r"),
        ])
    }

    /// A last piece that turns the s flag on for the rest of the pattern.
    fn dot_tail() -> impl Strategy<Value = (&'static str, &'static str)> {
        prop::sample::select(vec![
            ("", ""),
            ("(?s).", "(?s:.)"),
            ("(?s).a.", "(?s:.)a(?s:.)"),
        ])
    }

    /// Java's matches, from a search at the last end, and one character on
    /// after an empty match, as `Matcher.find` resumes.
    fn java_find_loop(re: &regex::bytes::Regex, hay: &[u8]) -> Spans {
        let mut out: Spans = Vec::new();
        let mut at = 0;
        while at <= hay.len() {
            let Some(c) = re.captures_at(hay, at) else {
                break;
            };
            let whole = c.get(0).unwrap();
            out.push(c.iter().map(|g| g.map(|g| (g.start(), g.end()))).collect());
            at = if whole.is_empty() {
                let next = hay[whole.end()..].utf8_chunks().next();
                whole.end()
                    + next.map_or(1, |c| {
                        c.valid()
                            .chars()
                            .next()
                            .map_or_else(|| c.invalid().len(), char::len_utf8)
                    })
            } else {
                whole.end()
            };
        }
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn java_dot_agrees_with_the_class_written_out(
            pieces in prop::collection::vec(dot_piece(), 1..4),
            tail in dot_tail(),
            ci in any::<bool>(),
            chars in prop::collection::vec(
                prop::sample::select(vec![
                    'a', 'A', 'b', 'x', '\n', '\r', '\u{85}', '\u{2028}', '\u{2029}', '\u{e9}', '.',
                ]),
                0..8,
            ),
        ) {
            let pattern: String = pieces.iter().map(|p| p.0).chain([tail.0]).collect();
            let written: String = pieces.iter().map(|p| p.1).chain([tail.1]).collect();
            let written = written.replace('%', JAVA_DOT);
            let hay: String = chars.into_iter().collect();
            let m = StrMatcher::builder()
                .java_dot(true)
                .ascii_case_insensitive(ci)
                .build(&pattern)
                .unwrap();
            let flags = if ci { "(?i)" } else { "" };
            let re = regex::bytes::Regex::new(&format!("{flags}{written}")).unwrap();
            prop_assert_eq!(ours(&m, hay.as_bytes()), regex_crate(&re, hay.as_bytes()), "{} as {}", pattern, written);
        }

        #[test]
        fn java_empty_matches_agree_with_the_find_loop(
            pattern in pattern(),
            hay in haystack(),
            template in template(),
        ) {
            let m = StrMatcher::builder().java_empty_matches(true).build(&pattern).unwrap();
            let re = regex::bytes::Regex::new(&pattern).unwrap();
            let want = java_find_loop(&re, &hay);
            let got = ours(&m, &hay);
            prop_assert_eq!(&got, &want, "captures_iter {}", pattern);
            let matches: Vec<(usize, usize)> = want.iter().filter_map(|c| c[0]).collect();
            let found: Vec<(usize, usize)> = m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
            prop_assert_eq!(&found, &matches, "find_iter {}", pattern);
            let rep = m.replacement(template, ReplaceSyntax::Rust);
            let (mut expected, mut last) = (Vec::new(), 0);
            for (caps, &(start, end)) in want.iter().zip(&matches) {
                expected.extend_from_slice(&hay[last..start]);
                let found = re.captures_at(&hay, start).unwrap();
                prop_assert_eq!(found.get(0).map(|g| (g.start(), g.end())), caps[0]);
                found.expand(template.as_bytes(), &mut expected);
                last = end;
            }
            expected.extend_from_slice(&hay[last..]);
            let replaced = m.replace_all(&hay, &rep);
            prop_assert_eq!(replaced.as_ref(), &expected[..], "replace_all {} {}", template, pattern);
            let got: Vec<&[u8]> = m.split(&hay).collect();
            prop_assert_eq!(got, pieces(&hay, &matches, usize::MAX), "split {}", pattern);
        }

        #[test]
        fn every_op_agrees_with_the_regex_crate(
            pattern in pattern(),
            hay in haystack(),
            template in template(),
        ) {
            let m = StrMatcher::new(&pattern).unwrap();
            let re = regex::bytes::Regex::new(&pattern).unwrap();
            assert_ops_agree(&m, &re, &hay, template);
        }

        #[test]
        fn case_insensitive_ops_agree_with_ascii_folding(
            pattern in prop::sample::select(vec![
                "foo", "(foo)", "(fo|ba)r", "Ab", r"(\w+)X", "[a-c]", "x(Y)z", "^(ab)", r"\bBA\b",
                "[^a]", "[^a-c]x", "[^b-y]+", "[[:^upper:]]", "[[:upper:]]b", r"[^\W]",
                r"\P{Lu}", r"\p{Ll}+", "[a-z&&[^c]]", "[^[^A]]",
            ]),
            parts in prop::collection::vec(
                prop::sample::select(vec![
                    "FOO", "foo", "Fo", "AB", "ab", "x", "Y", "y", "z", "bar", "BA", "r", " ",
                ]),
                0..8,
            ),
            template in template(),
        ) {
            let hay = parts.concat();
            let m = StrMatcher::builder().ascii_case_insensitive(true).build(pattern).unwrap();
            // With no Kelvin sign or long s in the haystack, Unicode folding is ASCII folding.
            let re = regex::bytes::Regex::new(&format!("(?i){pattern}")).unwrap();
            assert_ops_agree(&m, &re, hay.as_bytes(), template);
        }

        /// A folded literal, and a set of it and its first three bytes, by
        /// the option and inline, over haystacks of its own prefixes in mixed case.
        #[test]
        fn folded_literals_agree_with_the_regex_crate(
            needle in "[a-zA-Z0-9_]{3,12}",
            pieces in prop::collection::vec(
                (0..4usize, 0..3u8, prop::sample::select(vec!["", " ", "x", "_", "1"])),
                0..10,
            ),
            prefix_first in any::<bool>(),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (cut, case, filler) in pieces {
                let piece = &needle.as_bytes()[..needle.len().saturating_sub(cut)];
                hay.extend(match case {
                    0 => piece.to_ascii_lowercase(),
                    1 => piece.to_ascii_uppercase(),
                    _ => piece.to_vec(),
                });
                hay.extend_from_slice(filler.as_bytes());
            }
            let prefix = &needle[..3];
            let set = if prefix_first {
                format!("{prefix}|{needle}")
            } else {
                format!("{needle}|{prefix}")
            };
            for pattern in [needle.as_str(), set.as_str()] {
                let re = regex::bytes::RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .unicode(false)
                    .build()
                    .unwrap();
                let want: Vec<(usize, usize)> =
                    re.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
                let option = StrMatcher::builder()
                    .ascii_case_insensitive(true)
                    .build(pattern)
                    .unwrap();
                let inline = StrMatcher::new(&format!("(?i-u:{pattern})")).unwrap();
                for m in [&option, &inline] {
                    let got: Vec<(usize, usize)> =
                        m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
                    prop_assert_eq!(&got, &want, "{}", m.pattern());
                }
            }
        }

        #[test]
        fn ascii_classes_agree_with_the_sets_written_out(
            atoms in prop::collection::vec(
                (ascii_atom(), prop::sample::select(vec!["", "+", "*", "{1,2}"])),
                1..5,
            ),
            chars in prop::collection::vec(
                prop::sample::select(vec![
                    '1', '\u{663}', 'a', '\u{e9}', '_', ' ', '\u{a0}', '\n', '\x0B', '.', ']', '\\',
                    'd', 'x',
                ]),
                0..10,
            ),
        ) {
            let perl: String = atoms.iter().flat_map(|((p, _), q)| [*p, *q]).collect();
            let written: String = atoms.iter().flat_map(|((_, w), q)| [*w, *q]).collect();
            let hay: String = chars.into_iter().collect();
            let m = StrMatcher::builder().ascii_classes(true).build(&perl).unwrap();
            let re = regex::bytes::Regex::new(&written).unwrap();
            let found: Vec<(usize, usize)> =
                m.find_iter(hay.as_bytes()).map(|g| (g.start, g.end)).collect();
            let want: Vec<(usize, usize)> =
                re.find_iter(hay.as_bytes()).map(|g| (g.start(), g.end())).collect();
            prop_assert_eq!(found, want, "{} as {} on {:?}", perl, written, hay);
        }
    }

    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    mod backtracking {
        use crate::sub::core::{Classify, ErrorClass};
        use fancy_regex::Regex;

        use super::*;

        fn build(pattern: &str) -> StrMatcher {
            StrMatcher::builder()
                .backtracking(true)
                .build(pattern)
                .unwrap()
        }

        /// Spans `CPython` and node agree on, where fancy-regex's optimiser merges the repeats
        /// and matches another text or keeps another turn of the group.
        #[test]
        fn a_repeat_inside_a_repeat_matches_as_written() {
            let rows: &[(&str, &str, &[(usize, usize)])] = &[
                ("a+b??a*(?!z)", "ab", &[(0, 1)]),
                ("(?:a+)?b??a*(?!z)", "ab", &[(0, 1)]),
                ("a*b*?(?:a+)?(?!z)", "ab", &[(0, 1)]),
                ("(?:a+?)*(?!z)", "aab", &[(0, 2)]),
                ("(?:[ab]+?)*(?=c|$)", "abaac", &[(0, 4)]),
                ("(?:a+(?:ba+)?)+(?!z)", "abaaba", &[(0, 4)]),
                ("(a+?)*(?!z)", "aab", &[(0, 2), (1, 2)]),
                ("(a)*b?(a)+(?=c)", "aac", &[(0, 2), (0, 1), (1, 2)]),
                ("a*(?:aab)?a+(?!z)", "aaba", &[(0, 2)]),
                ("[ab]{1,3}b?[ab]{1,2}(?!z)", "abaaa", &[(0, 5)]),
                ("[ab]+b?[ab]{1,2}(?!z)", "abaaa", &[(0, 5)]),
                ("(?i:a){1,3}A?(?i:a){1,2}(?!z)", "aAaaa", &[(0, 5)]),
                ("a*(a)?a+(?!z)", "aa", &[(0, 2)]),
            ];
            for (pattern, hay, want) in rows {
                let m = build(pattern);
                assert_eq!(m.tier(), Tier::Backtracking, "{pattern}");
                let caps = m.captures_str(hay).unwrap();
                let got: Vec<_> = (0..m.group_len())
                    .filter_map(|i| caps.get(i).map(|g| (g.start, g.end)))
                    .collect();
                assert_eq!(&got, want, "{pattern} on {hay}");
            }
        }

        /// With case ignored by the builder too, `(?i:a)` and `a` are one thing repeated twice.
        #[test]
        fn a_repeat_beside_another_under_ignored_case_matches_as_written() {
            let builder = StrMatcher::builder().backtracking(true);
            let m = builder
                .ascii_case_insensitive(true)
                .build(r"(?i:a)+b??a*(?!z)");
            assert_eq!(
                m.unwrap().find(b"ab").map(|m| (m.start, m.end)),
                Some((0, 1))
            );
        }

        /// With its optimiser on, fancy-regex runs a pattern that ends in a lookahead on the
        /// regex crate. Backtracking, this one runs out of steps on a miss.
        #[test]
        fn a_trailing_lookahead_misses_long_text_within_the_limit() {
            let m = build(r"note:(.*\s)*(?=end_marker:)");
            assert_eq!(m.tier(), Tier::Backtracking);
            let miss = format!("note: {}", "one two three\n".repeat(500));
            assert!(!m.try_is_match_str(&miss).expect("within the limit"));
            let hit = format!("{miss}end_marker: x");
            let found = m.try_find_str(&hit).expect("within the limit").unwrap();
            assert_eq!((found.start, found.end), (0, miss.len()));
        }

        /// A split stops at the separator that makes its last piece, so a
        /// suffix that would pass the step limit is that piece, not an error.
        #[test]
        fn a_split_stops_before_a_search_that_would_pass_the_limit() {
            let m = build(r"(a*)*\1c");
            let hay = format!("1c2c{}b", "a".repeat(40));
            let (bytes, text) = (hay.as_bytes(), hay.as_str());
            let rest = &hay[4..];

            let pieces = m.try_splitn(bytes, 3).expect("a finished split");
            assert_eq!(
                pieces.collect::<Vec<_>>(),
                [&b"1"[..], b"2", rest.as_bytes()]
            );
            assert_eq!(
                m.splitn(bytes, 3).collect::<Vec<_>>(),
                [&b"1"[..], b"2", rest.as_bytes()]
            );
            assert_eq!(m.splitn_str(text, 3).collect::<Vec<_>>(), ["1", "2", rest]);
            // One more piece needs the search the limit stops.
            assert!(m.try_splitn(bytes, 4).is_err());
        }

        /// A search that passes the engine's step limit is `Err` from every
        /// `try_` form and a miss from the lossy one, and a search that
        /// finishes reads the same from both.
        #[test]
        fn a_search_past_the_limit_is_an_error_not_a_miss() {
            let m = build(r"(a*)*\1c");
            assert_eq!(m.tier(), Tier::Backtracking);
            let rep = m.replacement("x", ReplaceSyntax::Rust);
            let rep_groups = m.replacement("$1", ReplaceSyntax::Rust);
            let hay = format!("{}b", "a".repeat(40));
            let (bytes, text) = (hay.as_bytes(), hay.as_str());

            assert_eq!(m.try_is_match(bytes), Err(BacktrackLimitError));
            assert_eq!(m.try_is_match_str(text), Err(BacktrackLimitError));
            assert_eq!(m.try_find(bytes), Err(BacktrackLimitError));
            assert_eq!(m.try_find_str(text), Err(BacktrackLimitError));
            assert!(m.try_find_iter(bytes).is_err());
            assert!(m.try_find_iter_str(text).is_err());
            assert!(m.try_captures(bytes).is_err());
            assert!(m.try_splitn(bytes, 0).is_ok());
            // One piece is the haystack, so no search runs to pass the limit.
            assert_eq!(m.try_splitn(bytes, 1).unwrap().collect::<Vec<_>>(), [bytes]);
            assert!(m.try_splitn(bytes, 2).is_err());
            for rep in [&rep, &rep_groups] {
                assert!(m.try_replacen(bytes, 0, rep).is_err());
                assert!(m.try_replacen_str(text, 0, rep).is_err());
            }
            assert_eq!(BacktrackLimitError.class(), ErrorClass::Limit);

            assert!(!m.is_match(bytes));
            assert_eq!(m.find(bytes), None);
            assert_eq!(m.find_iter(bytes).count(), 0);
            assert_eq!(m.replace_all(bytes, &rep).as_ref(), bytes);
            assert_eq!(m.splitn(bytes, 2).collect::<Vec<_>>(), [bytes]);

            // A search that finishes reads the same either way.
            let done = b"aac";
            assert_eq!(m.try_is_match(done), Ok(m.is_match(done)));
            assert_eq!(m.try_find(done), Ok(m.find(done)));
            assert_eq!(
                m.try_find_iter(done).unwrap().collect::<Vec<_>>(),
                m.find_iter(done).collect::<Vec<_>>()
            );
            assert_eq!(
                m.try_replacen(done, 0, &rep).unwrap(),
                m.replace_all(done, &rep)
            );
            assert_eq!(
                m.try_captures(done).unwrap().map(|c| c.get(1)),
                m.captures(done).map(|c| c.get(1))
            );
        }

        #[test]
        fn crlf_reads_lookaround_patterns_on_the_backtracking_tier() {
            let pattern = r"(?m)^(?<!x)(.*)$";
            let hay = b"ab\r\ncd\r\n";
            let ends = |crlf: bool| -> Vec<(usize, usize)> {
                let m = StrMatcher::builder()
                    .backtracking(true)
                    .crlf(crlf)
                    .build(pattern)
                    .unwrap();
                assert_eq!(m.tier(), Tier::Backtracking);
                m.find_iter(hay).map(|g| (g.start, g.end)).collect()
            };
            // On, each line is without its `\r`, as in the LF twin. Off, `.` takes it.
            assert_eq!(ends(true), [(0, 2), (4, 6), (8, 8)]);
            assert_eq!(ends(false), [(0, 3), (4, 7), (8, 8)]);
        }

        #[test]
        fn lookaround_runs_on_the_backtracking_tier() {
            let m = build(r"(?<!\d)(?<year>\d{4})(?!\d)");
            assert_eq!((m.tier(), m.reason()), (Tier::Backtracking, "backtracking"));
            assert!(m.is_match(b"x2024y"));
            assert!(!m.is_match(b"12345"));
            assert_eq!(m.find(b"in 2024.").map(|g| (g.start, g.end)), Some((3, 7)));
            let caps = m.captures(b"on 1999-2024").unwrap();
            assert_eq!(caps.name("year").map(|g| (g.start, g.end)), Some((3, 7)));
            let rep = m.replacement("<$year>", ReplaceSyntax::Rust);
            assert_eq!(
                m.replace_all(b"1999 and 12345", &rep).as_ref(),
                b"<1999> and 12345"
            );
            assert_eq!(
                build(r"(a)\1").find(b"xaa").map(|g| (g.start, g.end)),
                Some((1, 3))
            );
            let parts: Vec<&[u8]> = build(r"(?<=,) ").split(b"a, b,c").collect();
            assert_eq!(parts, [&b"a,"[..], b"b,c"]);
            // A pattern that compiles on neither engine keeps the parser's error.
            let err = StrMatcher::builder()
                .backtracking(true)
                .build("(unclosed")
                .unwrap_err();
            assert!(matches!(err, BuildError::Syntax { .. }), "{err:?}");
            // The tier sits below Regex for a quality gate.
            let err = StrMatcher::builder()
                .backtracking(true)
                .min_tier(Tier::Regex)
                .on_below_min(OnBelowMin::Reject)
                .build(r"a(?=b)")
                .unwrap_err();
            assert!(matches!(err, BuildError::TierTooLow { .. }), "{err:?}");
            // A pattern the linear engine takes never reaches fancy-regex.
            assert_eq!(build(r"\d+").tier(), Tier::Regex);
        }

        /// The backtracking tier reads its length from fancy-regex's parse,
        /// lookaround counting none, and a replace reads every match to the
        /// end either way.
        #[test]
        fn a_lookaround_replace_reads_every_match_to_the_end() {
            let m = build(r"(?<=,)\d+$");
            assert_eq!(m.tier(), Tier::Backtracking);
            assert!(m.never_empty());
            for empty in [r"(?<=,)", r"(?=\d)\d*", r"(\d)?\1", r"a\K", r"(?:a(\K))b"] {
                assert!(!build(empty).never_empty(), "{empty}");
            }
            // A span search reads `\b` and `$` against the whole haystack,
            // keeps a match wholly inside the span, and finds none on this
            // tier.
            let within = |pattern: &str, hay: &str, to: usize| {
                StrMatcher::new(pattern)
                    .unwrap()
                    .find_within(hay.as_bytes(), 0, to)
                    .map(|m| (m.start, m.end))
            };
            assert_eq!(within(",", r#"a=1,b="x,y""#, 6), Some((3, 4)));
            assert_eq!(within(",", r#"a="x,y""#, 2), None);
            assert_eq!(within(r"a\b", "ab", 1), None);
            assert_eq!(within(r"a$", "ab", 1), None);
            assert_eq!(within("ab", "ab", 1), None);
            assert_eq!(within(r"a\b", "a b", 1), Some((0, 1)));
            // An anchored set keeps its first literal that fits the span.
            assert_eq!(within("^(?:abc|ab)", "abcd", 2), Some((0, 2)));
            assert_eq!(within("^(?:abc|ab)", "abcd", 3), Some((0, 3)));
            assert_eq!(within("^abc", "abcdef", 2), None);
            assert_eq!(within("^abc$", "abc", 2), None);
            // A literal search may read past its match to rule out a longer
            // literal, and an anchored set compares each one.
            for (pattern, overhead) in [
                (",", Some(0)),
                ("abc|a", Some(2)),
                ("^(?:abc|ab)", Some(6)),
                ("^abc", Some(3)),
                (r"\s+", None),
            ] {
                assert_eq!(
                    StrMatcher::new(pattern).unwrap().match_overhead(),
                    overhead,
                    "{pattern}"
                );
            }
            assert_eq!(m.find_within(b"1,22", 0, 4), None);
            let rep = m.replacement("X", ReplaceSyntax::Rust);
            for (hay, want) in [("1,22,33", "1,22,X"), ("a,12", "a,X"), ("12", "12")] {
                assert_eq!(m.replace_all_str(hay, &rep), want, "{hay}");
            }
        }

        #[test]
        fn lookaround_patterns_build() {
            let shipped = env_patterns("GRIPPO_STRMATCH_JAVA_PATTERNS").unwrap_or_default();
            let patterns = JAVA_SHAPES
                .iter()
                .copied()
                .chain(shipped.iter().map(String::as_str));
            for pattern in patterns.filter(|p| LOOKAROUND.iter().any(|l| p.contains(l))) {
                let m = StrMatcher::builder()
                    .backtracking(true)
                    .ascii_classes(true)
                    .build(pattern)
                    .unwrap();
                assert_eq!(m.tier(), Tier::Backtracking, "{pattern}");
            }
        }

        #[test]
        fn java_line_end_on_the_backtracking_tier() {
            let java = |pattern: &str| {
                StrMatcher::builder()
                    .backtracking(true)
                    .java_line_end(true)
                    .build(pattern)
                    .unwrap()
            };
            // (pattern, haystack, Java's matches), read from the Pattern docs.
            let rows: &[(&str, &str, &[(usize, usize)])] = &[
                // A pair of characters not at the end, as a MAC formatter writes it.
                ("(..)(?!$)", "aabb\n", &[(0, 2)]),
                ("(..)(?!$)", "aabb", &[(0, 2)]),
                ("(..)(?!$)", "aa\nbb", &[(0, 2)]),
                ("(?<=a)$", "a\r\n", &[(1, 1)]),
                ("a$\n", "a\n", &[(0, 2)]),
                (r"a$\b", "a\n", &[(0, 1)]),
                (r"a$\z", "a\n", &[]),
                (r"a$\z", "a", &[(0, 1)]),
                (r"\d+$\s*", "12\n", &[(0, 3)]),
            ];
            for (pattern, hay, want) in rows {
                let m = java(pattern);
                assert_eq!(m.tier(), Tier::Backtracking, "{pattern}");
                let found: Vec<(usize, usize)> = m
                    .find_iter(hay.as_bytes())
                    .map(|g| (g.start, g.end))
                    .collect();
                assert_eq!(&found, want, "{pattern} on {hay:?}");
            }
            let mac = java("(..)(?!$)");
            let rep = mac.replacement("$1:", ReplaceSyntax::Java);
            for (hay, want) in [("001122aabbcc", "00:11:22:aa:bb:cc"), ("aabb\n", "aa:bb\n")] {
                assert_eq!(
                    &*mac.replace_all(hay.as_bytes(), &rep),
                    want.as_bytes(),
                    "{hay:?}"
                );
            }
            let plain: Vec<(usize, usize)> = build("(..)(?!$)")
                .find_iter(b"aabb\n")
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(plain, [(0, 2), (2, 4)]);
            for pattern in ["(?m)(?<=a)$", "(?x)(?<=a) $"] {
                let err = StrMatcher::builder()
                    .backtracking(true)
                    .java_line_end(true)
                    .build(pattern)
                    .unwrap_err();
                assert!(
                    matches!(err, BuildError::Dialect { .. }),
                    "{pattern}: {err:?}"
                );
            }
        }

        #[test]
        fn java_dot_and_empty_matches_on_the_backtracking_tier() {
            // (pattern, haystack, Java's matches), read from the Pattern and
            // Matcher docs: none was run on a JVM.
            let rows: &[(&str, &str, &[(usize, usize)])] = &[
                ("(?<=a).", "a\r", &[]),
                ("(?<=a).", "ab", &[(1, 2)]),
                (".(?=b)", "\u{2028}b", &[]),
                ("(?s).(?=b)", "\rb", &[(0, 1)]),
                ("(?!b)x*", "xa", &[(0, 1), (1, 1), (2, 2)]),
                (r"(a)\1.*", "aax\r", &[(0, 3)]),
            ];
            for (pattern, hay, want) in rows {
                let m = StrMatcher::builder()
                    .backtracking(true)
                    .java_dot(true)
                    .java_empty_matches(true)
                    .build(pattern)
                    .unwrap();
                assert_eq!(m.tier(), Tier::Backtracking, "{pattern}");
                assert_every_op_finds(&m, hay.as_bytes(), want, &format!("{pattern} on {hay:?}"));
            }
            let err = StrMatcher::builder()
                .backtracking(true)
                .java_dot(true)
                .build("(?x)(?<=a) .")
                .unwrap_err();
            assert!(matches!(err, BuildError::Dialect { .. }), "{err:?}");
        }

        /// Java's matches on fancy-regex, from a search at the last end, and
        /// one character on after an empty match.
        fn java_find_loop_fancy(re: &Regex, hay: &str) -> Vec<(usize, usize)> {
            let mut out: Vec<(usize, usize)> = Vec::new();
            let mut at = 0;
            while at <= hay.len() {
                let Some(m) = re.find_from_pos(hay, at).unwrap() else {
                    break;
                };
                out.push((m.start(), m.end()));
                at = if m.start() == m.end() {
                    m.end() + hay[m.end()..].chars().next().map_or(1, char::len_utf8)
                } else {
                    m.end()
                };
            }
            out
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1024))]

            /// Java's `.` and iteration on the backtracking tier give the
            /// answers of the class written out and Java's find loop on
            /// fancy-regex.
            #[test]
            fn java_dot_and_empty_matches_agree_with_fancy_regex(
                first in prop::sample::select(vec![
                    ("(?<=a).", "(?<=a)%"),
                    ("(?!b).?", "(?!b)%?"),
                    (".(?=x)", "%(?=x)"),
                    (r"(?<!\r).+?", r"(?<!\r)%+?"),
                    ("(?s:.)(?=a)", "(?s:.)(?=a)"),
                    (r"(a)\1.*", r"(a)\1%*"),
                    ("x*(?!a)", "x*(?!a)"),
                ]),
                rest in prop::collection::vec(
                    prop::sample::select(vec![("", ""), (".", "%"), ("a*", "a*"), ("(?s:.)", "(?s:.)")]),
                    0..3,
                ),
                hay in prop::collection::vec(
                    prop::sample::select(vec!["a", "b", "x", "\n", "\r", "\u{85}", "\u{2028}", "\u{e9}"]),
                    0..7,
                ),
            ) {
                let pattern: String = std::iter::once(first.0).chain(rest.iter().map(|r| r.0)).collect();
                let written: String = std::iter::once(first.1).chain(rest.iter().map(|r| r.1)).collect();
                let written = written.replace('%', JAVA_DOT);
                let hay = hay.concat();
                let m = StrMatcher::builder()
                    .backtracking(true)
                    .java_dot(true)
                    .java_empty_matches(true)
                    .build(&pattern)
                    .unwrap();
                prop_assert_eq!(m.tier(), Tier::Backtracking);
                let re = Regex::new(&written).unwrap();
                let want = java_find_loop_fancy(&re, &hay);
                let found: Vec<(usize, usize)> = m.find_iter(hay.as_bytes()).map(|g| (g.start, g.end)).collect();
                prop_assert_eq!(&found, &want, "find_iter {} as {}", pattern, written);
                let groups: Vec<(usize, usize)> = m
                    .captures_iter(hay.as_bytes())
                    .filter_map(|c| c.get(0).map(|g| (g.start, g.end)))
                    .collect();
                prop_assert_eq!(&groups, &want, "captures_iter {}", pattern);
                let rep = m.replacement("<$0$9>", ReplaceSyntax::Java);
                let replaced = m.replace_all(hay.as_bytes(), &rep);
                prop_assert_eq!(replaced.as_ref(), &wrapped(hay.as_bytes(), &want, 0)[..], "replace_all {}", pattern);
            }
        }

        fn line_end_shape() -> impl Strategy<Value = String> {
            let shape = prop::sample::select(vec![
                "%a$",
                "%a%b$",
                "%a$|%b",
                "(?:%a|%b)$",
                "^%a$",
                "(%a)$",
                "%a(?:$|%b)",
                "(%a)$()",
                "%a$$",
                "(%a$)|(%b)",
            ]);
            let part = prop::sample::select(vec![
                r"\d+",
                r"\d*",
                r"\s+",
                r"\s+?",
                r"\s*",
                "a",
                "(a)",
                ".*",
                ".+?",
                r"(\d+)",
                "[ab]+?",
                "x?",
                "\n",
                "\r",
                r"(?:\r\n)?",
                "b",
                "(?:a|ab)",
            ]);
            // `%b` can stand in a branch with no `$`, where an empty match
            // would fall inside a character: these bytes engines report one
            // there and fancy-regex on `&str` doesn't.
            let solid = prop::sample::select(vec![
                r"\d+", r"\s+", r"\s+?", "a", "(a)", ".+?", r"(\d+)", "[ab]+?", "\n", "\r", "b",
                "(?:a|ab)",
            ]);
            (shape, part, solid).prop_map(|(shape, a, b)| shape.replace("%a", a).replace("%b", b))
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(1024))]

            /// The rewrite with a marked terminator gives the answers of
            /// `$` read with a lookahead, a second, independent reading.
            #[test]
            fn java_line_end_agrees_with_a_lookahead(
                pattern in line_end_shape(),
                hay in prop::collection::vec(
                    prop::sample::select(vec![
                        "a", "A", "b", "1", "23", " ", "\n", "\r", "\r\n", "\u{85}", "\u{2028}", "x",
                    ]),
                    0..7,
                ),
                ci in any::<bool>(),
                template in template(),
            ) {
                let hay = hay.concat();
                let m = StrMatcher::builder()
                    .java_line_end(true)
                    .ascii_case_insensitive(ci)
                    .build(&pattern)
                    .unwrap();
                prop_assert_ne!(m.tier(), Tier::Backtracking);
                let text = crate::sub::strmatch::strmatch::dialect::java_line_ends_text(&pattern, crate::sub::strmatch::strmatch::dialect::Terminators::Java).unwrap();
                let re = fancy_regex::RegexBuilder::new(&text).case_insensitive(ci).build().unwrap();
                prop_assert_eq!(ours(&m, hay.as_bytes()), spans(&re, &hay), "captures {}", pattern);
                let rep = m.replacement(template, ReplaceSyntax::Rust);
                let want = re.try_replacen(&hay, 0, template).unwrap();
                let got = m.replace_all(hay.as_bytes(), &rep);
                prop_assert_eq!(got.as_ref(), want.as_bytes(), "replace {}", pattern);
                let text = m.replace_all_str(&hay, &rep);
                prop_assert_eq!(&*text, &*want, "str {}", pattern);
                let got: Vec<&[u8]> = m.split(hay.as_bytes()).collect();
                let want: Vec<&[u8]> = re.split(&hay).map(|p| p.unwrap().as_bytes()).collect();
                prop_assert_eq!(got, want, "split {}", pattern);
                prop_assert_eq!(m.is_match(hay.as_bytes()), re.is_match(&hay).unwrap(), "{}", pattern);
            }
        }

        fn spans(re: &Regex, hay: &str) -> Spans {
            re.captures_iter(hay)
                .map(|c| {
                    let c = c.unwrap();
                    (0..c.len())
                        .map(|i| c.get(i).map(|g| (g.start(), g.end())))
                        .collect()
                })
                .collect()
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            #[test]
            fn every_op_agrees_with_fancy_regex(
                first in prop::sample::select(vec![
                    r"(?<!\d)\d{2}(?!\d)", "a(?=b)", "(?<=x)y+", r"(a)\1", "(?!a).", "(?<n>b)(?=c)",
                ]),
                rest in prop::collection::vec(
                    prop::sample::select(vec!["a(?=b)", "(?<=x)y+", "foo", r"(\d+)", "c?", "(b)"]),
                    0..2,
                ),
                hay in prop::collection::vec(
                    prop::sample::select(vec!["a", "b", "c", "x", "y", "1", "23", "foo", "\u{e9}", " "]),
                    0..9,
                ),
                template in template(),
            ) {
                let pattern = format!("{first}{}", rest.concat());
                let hay = hay.concat();
                let m = build(&pattern);
                prop_assert_eq!(m.tier(), Tier::Backtracking);
                let re = Regex::new(&pattern).unwrap();
                prop_assert_eq!(ours(&m, hay.as_bytes()), spans(&re, &hay), "captures {}", pattern);
                let rep = m.replacement(template, ReplaceSyntax::Rust);
                let want = re.try_replacen(&hay, 0, template).unwrap();
                let got = m.replace_all(hay.as_bytes(), &rep);
                prop_assert_eq!(got.as_ref(), want.as_bytes(), "replace {}", pattern);
                let text = m.replace_all_str(&hay, &rep);
                prop_assert_eq!(&*text, &*want, "str {}", pattern);
                let got: Vec<&[u8]> = m.split(hay.as_bytes()).collect();
                let want: Vec<&[u8]> = re.split(&hay).map(|p| p.unwrap().as_bytes()).collect();
                prop_assert_eq!(got, want, "split {}", pattern);
            }
        }
    }
}

/// The Java readings rewrite pattern text before parsing it, so each builds
/// a pattern or refuses it by error, never panicking inside a character.
mod rewrite_text {
    use super::*;
    use proptest::prelude::*;

    fn builds_or_refuses(pattern: &str) {
        let built = std::panic::catch_unwind(|| {
            let builder = StrMatcher::builder()
                .ascii_classes(true)
                .java_line_end(true)
                .java_dot(true);
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            let builder = builder.backtracking(true);
            builder.build(pattern).map(drop)
        });
        assert!(built.is_ok(), "panics on {pattern:?}");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn any_pattern_text_builds_or_refuses(
            pieces in prop::collection::vec(prop::sample::select(vec![
                "[", "]", "[:", "\\", "(", "(?", "(?s)", "(?x)", ")", "$", ".", "-", "a", "d",
                "\u{e9}", "\u{2028}", "\u{1f600}",
            ]), 0..16),
            text in "\\PC{0,16}",
        ) {
            builds_or_refuses(&pieces.concat());
            builds_or_refuses(&text);
        }
    }
}

mod java_dialect {
    use super::*;

    /// `\b` and `\B` ahead of lookaround or a possessive repeat read as ASCII
    /// word boundaries on the backtracking tier, as they do without it.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn word_boundaries_read_on_the_backtracking_tier() {
        let build = |p: &str| {
            StrMatcher::builder()
                .dialect(Dialect::Java)
                .backtracking(true)
                .build(p)
                .unwrap()
        };
        let spans = |p: &str, hay: &str| -> Vec<(usize, usize)> {
            build(p)
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect()
        };
        assert_eq!(spans(r"\bfoo(?=\.)", "foo. foo_ foo."), [(0, 3), (10, 13)]);
        assert_eq!(spans(r"\b\w++\b", "ab \u{e9}cd"), [(0, 2), (5, 7)]);
        assert_eq!(spans(r"\B\w(?!\w)", "ab c"), [(1, 2)]);
    }

    fn java(pattern: &str) -> Result<StrMatcher, BuildError> {
        StrMatcher::builder().dialect(Dialect::Java).build(pattern)
    }

    fn spans(m: &StrMatcher, hay: &str) -> Vec<(usize, usize)> {
        m.find_iter(hay.as_bytes())
            .map(|g| (g.start, g.end))
            .collect()
    }

    /// Java's syntax read the Java way. Matches are those `java.util.regex`
    /// gives per its `Pattern` docs, byte offsets into UTF-8.
    #[test]
    fn reads_java_syntax() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            // Quoting, quantifiers after a quote bind its last character.
            (r"\Qa.b\E", "axb a.b", &[(4, 7)]),
            (r"\Qa.b", "a.b", &[(0, 3)]),
            (r"[\Q-]\E]+", "a-]b", &[(1, 3)]),
            (r"\Qab\E+", "abbb", &[(0, 4)]),
            (r"\Q%{WORD}\E", "x%{WORD}", &[(1, 8)]),
            (r"\Q[\d](?i)$\E", r"[\d](?i)$", &[(0, 9)]),
            // \h \v \R and their classes as operands.
            (r"\h+", "a\u{2000}\tb", &[(1, 5)]),
            (r"\h", "\u{180e}", &[(0, 3)]),
            (r"\H", " a", &[(1, 2)]),
            (r"\v", "a\u{2028}", &[(1, 4)]),
            (r"[\v]", "\u{b}", &[(0, 1)]),
            (r"[\h&&[^\t]]", "\t ", &[(1, 2)]),
            (r"[^\h]", " a", &[(1, 2)]),
            (r"[\v&&[^\n]]", "\n\r", &[(1, 2)]),
            (r"[\H\V]", "\t", &[(0, 1)]),
            (r"\R", "a\r\nb\u{85}", &[(1, 3), (4, 6)]),
            (r"\A\R\n\z", "\r\n", &[(0, 2)]),
            // Character escapes.
            (r"\e\a", "\u{1b}\u{7}", &[(0, 2)]),
            (r"\0101", "A", &[(0, 1)]),
            (r"\07", "\u{7}", &[(0, 1)]),
            (r"\0377", "\u{ff}", &[(0, 2)]),
            (r"\0400", " 0", &[(0, 2)]),
            (r"\0777", "?7", &[(0, 2)]),
            (r"\0400+", " 000", &[(0, 4)]),
            (r"\cA", "\u{1}", &[(0, 1)]),
            (r"\ca", "!", &[(0, 1)]),
            (r"\c?", "\u{7f}", &[(0, 1)]),
            (r"\x41\x{263A}", "A\u{263a}", &[(0, 4)]),
            (r"\u0041", "A", &[(0, 1)]),
            (r"\uD83D\uDE00", "\u{1f600}", &[(0, 4)]),
            (r"\<a\>", "<a>", &[(0, 3)]),
            ("a#b c", "a#b c", &[(0, 5)]),
            // Properties: bare POSIX names ASCII, categories and Is scripts.
            (r"\p{Alpha}+", "ab\u{e9}", &[(0, 2)]),
            (r"\p{Alpha}", "\u{e9}", &[]),
            (r"\p{Digit}", "\u{663}", &[]),
            (r"\P{Digit}", "1a", &[(1, 2)]),
            (r"[\p{Punct}]", "a!", &[(1, 2)]),
            (r"[\P{Alpha}]", "a1", &[(1, 2)]),
            (r"\p{javaLowerCase}", "\u{e9}", &[(0, 2)]),
            (r"\p{IsLatin}", "\u{e9}", &[(0, 2)]),
            (r"\p{IsGREEK}", "\u{3b1}", &[(0, 2)]),
            (r"\p{sc=Greek}", "a\u{3b1}", &[(1, 3)]),
            (r"\p{Lu}", "aB", &[(1, 2)]),
            (r"\p{IsLu}", "aB", &[(1, 2)]),
            (r"\pL", "1\u{e9}", &[(1, 3)]),
            (r"\p{gc=Nd}", "a\u{663}", &[(1, 3)]),
            // ASCII \d and \b, ASCII-only (?i).
            (r"\d", "\u{663}5", &[(2, 3)]),
            (r"\babc\b", "\u{e9}abc\u{e9}", &[(2, 5)]),
            (r"\Babc", "xabc", &[(1, 4)]),
            ("(?i)k", "K\u{212a}", &[(0, 1)]),
            ("(?i)s", "\u{17f}S", &[(2, 3)]),
            ("(?i)\u{e9}", "\u{c9}\u{e9}", &[(2, 4)]),
            // Classes in the subset both engines read alike.
            ("[[:alpha:]]", "x:a", &[(1, 2), (2, 3)]),
            ("[a-d[m-p]]", "cn z", &[(0, 1), (1, 2)]),
            ("[a-z&&[^aeiou]]", "ab", &[(1, 2)]),
            ("[]a]", "]", &[(0, 1)]),
            ("[-a]", "-", &[(0, 1)]),
            ("[a-]", "-", &[(0, 1)]),
            ("[a&b]", "&", &[(0, 1)]),
            ("[a~b]", "~", &[(0, 1)]),
            // Groups, flags, quantifiers, the dot.
            ("(?<a1>x)", "x", &[(0, 1)]),
            ("a{2}", "aaa", &[(0, 2)]),
            ("a{2,}?", "aaa", &[(0, 2)]),
            ("(?s).", "\n", &[(0, 1)]),
            ("(?s:a.b)", "a\nb", &[(0, 3)]),
            (".", "\r", &[]),
            // Anchors where Java's $ and \Z hold.
            (r"x\Z", "x\n", &[(0, 1)]),
            (r"\Z", "x\n", &[(1, 1), (2, 2)]),
            ("$", "x\r\n", &[(1, 1), (3, 3)]),
            (r"\z", "x\r\n", &[(3, 3)]),
            (r"\Z", "x\n\n", &[(2, 2), (3, 3)]),
            ("$", "x\u{c}", &[(2, 2)]),
            (r"\Z", "x\u{2028}", &[(1, 1), (4, 4)]),
        ];
        for (pattern, hay, want) in rows {
            let m = java(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert_eq!(&spans(&m, hay), want, "{pattern} on {hay:?}");
            assert_eq!(m.dialect(), Dialect::Java);
        }
    }

    /// Java's `Matcher.matches()` is `^(?:p)\z`: the whole text or no match, the group
    /// leaves p's own group numbers and names alone, and `.`, `\h` and a class read as
    /// Java reads them.
    #[test]
    fn java_matches_is_an_anchored_non_capturing_group() {
        let whole = |p: &str| java(&format!(r"^(?:{p})\z"));
        let rows: &[(&str, &str, bool)] = &[
            ("a", "a", true),
            ("a", "a\n", false),
            ("a", "ba", false),
            ("a|ab", "ab", true),
            ("a|ab", "abc", false),
            (r"\d+", "123", true),
            (r"\d+", "123\n", false),
            (r"\d+", "12 3", false),
            (r"\d+", "\u{663}", false),
            ("a.c", "abc", true),
            ("a.c", "a\nc", false),
            ("a.c", "a\u{2028}c", false),
            (r"\p{Alpha}+\h*", "ab \t", true),
            (r"\p{Alpha}+\h*", "ab \n", false),
            ("[a-c&&[^b]]+", "acca", true),
            ("[a-c&&[^b]]+", "abc", false),
            ("", "", true),
            ("", "a", false),
        ];
        for (pattern, hay, want) in rows {
            let m = whole(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert_eq!(m.is_match(hay.as_bytes()), *want, "{pattern} on {hay:?}");
            assert_eq!(
                spans(&m, hay).len(),
                usize::from(*want),
                "{pattern} on {hay:?}"
            );
        }
        for broken in ["(?:a", "a)", "[a", r"(?<1x>a)", "a{2,1}"] {
            assert!(whole(broken).is_err(), "{broken} built");
        }

        let m = whole(r"(?<year>\d{4})-(?<month>\d\d)(?:-(\d\d))?").unwrap();
        assert_eq!(m.group_len(), 4);
        assert_eq!(
            m.group_names().collect::<Vec<_>>(),
            [None, Some("year"), Some("month"), None]
        );
        let caps = m.captures(b"2026-12-19").unwrap();
        let text = |i| caps.get(i).map(|g| &"2026-12-19"[g.start..g.end]);
        assert_eq!(
            (text(0), text(1), text(2), text(3)),
            (Some("2026-12-19"), Some("2026"), Some("12"), Some("19"))
        );
        assert_eq!(caps.name("month").map(|g| (g.start, g.end)), Some((5, 7)));
        let short = m.captures(b"2026-12").unwrap();
        assert_eq!((short.get(3), short.get(0).map(|g| g.end)), (None, Some(7)));
        assert!(m.captures(b"2026-12-19\n").is_none());
    }

    /// Each construct the dialect can't read the Java way fails by name,
    /// never with another meaning.
    #[test]
    fn refuses_what_it_cant_read() {
        let refused = [
            // Flags.
            "(?U)a",
            "a(?i)b",
            "(?i:a)",
            "(?m)^a",
            "(?d).",
            "(?x)a b",
            "(?iu)i",
            "(?ui)i",
            r"(?U)\d+",
            "(?iU)k",
            r"(?U:\w+)",
            r"\w+(?-U:\w+)",
            r"(?U-u)\w+",
            "(?i)(?-i)abc",
            "(?i)(?u)k",
            "(?i)(?-i:abc)",
            "(?-u:a)",
            "(?c)a",
            "(?)a",
            "(?#c)a",
            // Properties.
            r"\p{InGreek}",
            r"\p{block=Greek}",
            r"\p{javaMirrored}",
            r"\p{IsAlpha}",
            r"\p{IsDigit}",
            r"\p{IsSpace}",
            r"\P{IsDigit}",
            r"\p{IsAlphabetic}",
            r"\p{Latin}",
            r"\p{Cs}",
            r"\p{all}",
            r"(?i)\p{javaLowerCase}",
            r"(?i)\p{Lu}",
            r"(?i)\P{javaLowerCase}",
            r"(?i)\p{Alpha}",
            // Escapes.
            r"a\",
            r"\08",
            r"\0",
            r"\c",
            r"\xZ1",
            r"\x{110000}",
            r"\u{1F600}",
            r"\uD83D",
            r"\uDE00",
            r"\G",
            r"\b{g}",
            r"\N{LATIN SMALL LETTER A}",
            r"\X",
            r"\K",
            r"\y",
            // Classes.
            r"[\R]",
            r"\R{2}",
            r"\R+",
            r"(?:\R){2}",
            r"(a|(\R))*",
            r"[\Z]",
            r"[\b]",
            r"[\1]",
            r"[\v-\r]",
            r"[a-\h]",
            r"[\h-a]",
            "[a~~a]",
            "[a--b]",
            "[a-[b]]",
            "[&&a]",
            "[a&&]",
            "[^a[b]]",
            "[^a&&b]",
            "[a-z-9]",
            r"[\d-a]",
            "[abc",
            // Groups and quantifiers.
            "(?<1a>x)",
            "(?<a_b>x)",
            "(?<_a>x)",
            "(?P<a>x)",
            "(?<a>x)(?<a>y)",
            r"\k<a",
            "a**",
            "a{2}{3}",
            "*a",
            "a|*b",
            "^*",
            "a{",
            "a{,2}",
            "a{x}",
            // Backtracking constructs without the backtracking tier.
            r"\Aa++a\z",
            "a*+",
            "a?+",
            "a{2}+",
            "a{1,}+",
            "(?>a)",
            "(?=a)a",
            "(?!a)b",
            "(?<=a)b",
            "(?<!a)b",
            r"(a)\1",
            r"(?<n>a)\k<n>",
        ];
        for pattern in refused {
            match java(pattern) {
                Err(BuildError::Dialect { hint, .. }) => assert!(!hint.is_empty(), "{pattern}"),
                other => panic!("{pattern}: want a dialect refusal, got {other:?}"),
            }
        }
        assert!(matches!(java("(?i)"), Err(BuildError::Empty)));
        // Nesting past the tokenizer's limit is refused, not a stack overflow.
        for deep in ["[".repeat(100_000), "(".repeat(100_000) + "a++"] {
            assert!(matches!(java(&deep), Err(BuildError::Dialect { .. })));
        }
        let nested = "[".repeat(100) + "a" + &"]".repeat(100);
        assert!(java(&nested).is_ok(), "a class nested 100 deep reads");
        assert!(matches!(
            StrMatcher::builder().dialect(Dialect::Oniguruma).build("a"),
            Err(BuildError::Dialect { .. })
        ));
    }

    /// The Rust dialect is the default and reads as before.
    #[test]
    fn rust_stays_the_default() {
        let m = StrMatcher::new(r"\d").unwrap();
        assert_eq!(m.dialect(), Dialect::Rust);
        assert!(
            m.is_match("\u{663}".as_bytes()),
            "Rust reads \\d as Unicode"
        );
        let rust = StrMatcher::builder()
            .dialect(Dialect::Rust)
            .build(r"\d")
            .unwrap();
        assert!(rust.is_match("\u{663}".as_bytes()));
        let unicode = StrMatcher::builder()
            .dialect(Dialect::Java)
            .ascii_classes(false)
            .build(r"\d")
            .unwrap();
        assert!(
            unicode.is_match("\u{663}".as_bytes()),
            "a setter after dialect() reads that setting the Rust way"
        );
    }

    /// A leading `(?i)` folds its own pattern and no other in a set.
    #[test]
    fn folds_per_pattern_in_a_set() {
        let set = StrMatcher::builder()
            .dialect(Dialect::Java)
            .build_set(["(?i)hello", "WORLD"])
            .unwrap();
        let hits: Vec<(usize, usize, usize)> = set
            .find_iter(b"HELLO world WORLD")
            .map(|m| (m.start, m.end, m.index))
            .collect();
        assert_eq!(hits, [(0, 5, 0), (12, 17, 1)]);
    }

    /// Possessive, atomic, lookaround and backreferences on the backtracking
    /// tier, never on the linear parser, which reads `a++` as a repetition of
    /// a repetition. A fold there would be Unicode, so it is refused.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn runs_backtracking_constructs_on_that_tier() {
        let java = |pattern: &str| {
            StrMatcher::builder()
                .dialect(Dialect::Java)
                .backtracking(true)
                .build(pattern)
        };
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (r"\Aa++a\z", "aa", &[]),
            (r"\Aa{1,}+a\z", "aa", &[]),
            ("a{2}+a", "aaa", &[(0, 3)]),
            ("(?>a+)a", "aaa", &[]),
            (r"(a)\12", "aa2", &[(0, 3)]),
            (r"(a)\1", "aa", &[(0, 2)]),
            (r"(?<n>a)\k<n>", "aa", &[(0, 2)]),
            // A backreference to a repeated group reads its last iteration.
            (r"^(?:(\d+)+,)\1$", "12,2", &[(0, 4)]),
            (r"^(a+)+\1$", "aaa", &[(0, 3)]),
            ("(?<=a)b", "ab", &[(1, 2)]),
            // A flag group's `)` never closes the group it sits in.
            ("(?:(?s).)(?=x)x", "\nx", &[(0, 2)]),
            ("(?:(?s).).(?=x)", "\n\nx", &[]),
            (r"(?!a)\w", "ab", &[(1, 2)]),
            // Each iteration of a possessive repeat is atomic in Java.
            ("(?:aa|a){2}+b", "aab", &[]),
            ("(?>(?:aa|a){2})b", "aab", &[(0, 3)]),
            ("(?:aa|a){1,2}+b", "aab", &[(0, 3)]),
            ("(?:x)a{2}+a", "xaaa", &[(0, 4)]),
        ];
        for (pattern, hay, want) in rows {
            let m = java(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert_eq!(m.tier(), Tier::Backtracking, "{pattern}");
            assert_eq!(&spans(&m, hay), want, "{pattern} on {hay:?}");
        }
        for pattern in [
            "(?i)(?=k)k",
            "(?i)(\u{e9})\\1",
            "(?i)a++",
            "(?i)a$b",
            r"(a)\2",
        ] {
            assert!(
                matches!(java(pattern), Err(BuildError::Dialect { .. })),
                "{pattern}"
            );
        }
    }
}

/// What a dialect did with the rows a reference engine wrote, and the checker
/// each dialect's tests against its engine share.
mod engine_rows {
    use super::*;

    /// What the dialect did with a set of engine rows.
    #[derive(Default)]
    pub(super) struct Outcome {
        /// Rows the engine reads.
        pub(super) rows: usize,
        /// Patterns read, each compared on at least one haystack and giving
        /// the engine's matches on every haystack compared.
        pub(super) read: usize,
        /// Haystack comparisons run.
        pub(super) compared: usize,
        /// Haystack comparisons skipped because the engine's span falls
        /// between the halves of a surrogate pair, or the row has no answer
        /// for the haystack.
        pub(super) skipped: usize,
        /// Patterns the engine throws on that the dialect refuses too.
        pub(super) both_refuse: usize,
        /// Patterns the engine reads that the dialect refuses by name: the
        /// row's source and the hint.
        pub(super) refused: Vec<String>,
        /// Every difference from the engine: a misread, an unnamed refusal, a
        /// panic, a build where the engine throws, or a malformed row.
        pub(super) wrong: Vec<String>,
    }

    impl Outcome {
        /// The hints of the refusals, each with how many rows it refused.
        pub(super) fn hints(&self) -> Vec<(String, usize)> {
            let mut counts: Vec<(String, usize)> = Vec::new();
            for line in &self.refused {
                let hint = line.split_once(' ').map_or(line.as_str(), |(_, h)| h);
                match counts.iter_mut().find(|(h, _)| h == hint) {
                    Some((_, n)) => *n += 1,
                    None => counts.push((hint.to_owned(), 1)),
                }
            }
            counts.sort();
            counts
        }
    }

    /// The engine's spans as UTF-8 offsets, `None` when one falls between the
    /// halves of a surrogate pair, where UTF-8 has no offset, or when the
    /// engine gave no answer for the haystack.
    fn spans(value: &serde_json::Value) -> Option<Vec<(usize, usize)>> {
        value
            .as_array()?
            .iter()
            .map(|pair| {
                let at = |i: usize| usize::try_from(pair[i].as_i64().unwrap()).ok();
                Some((at(0)?, at(1)?))
            })
            .collect()
    }

    /// The fewest patterns a random fixture holds.
    const RANDOM_MIN_PATTERNS: usize = 500;

    /// Check the random fixture the environment variable `var` names, when it
    /// does. A short file, or one the dialect reads too little of to prove
    /// anything, fails.
    pub(super) fn check_random(
        var: &str,
        build: &dyn Fn(&str, &str) -> Result<StrMatcher, BuildError>,
        engine: &str,
        min_read_percent: usize,
    ) {
        let Ok(path) = std::env::var(var) else {
            eprintln!("{var} is unset: no random patterns checked");
            return;
        };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let out = check(&text, build, engine);
        eprintln!(
            "read {} of {}, refused {}, both refuse {}, compared {}, skipped {}",
            out.read,
            out.rows,
            out.refused.len(),
            out.both_refuse,
            out.compared,
            out.skipped
        );
        for (hint, n) in out.hints() {
            eprintln!("{n:4} {hint}");
        }
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        let patterns = out.rows + out.both_refuse;
        assert!(
            patterns >= RANDOM_MIN_PATTERNS,
            "{path} holds {patterns} patterns, under {RANDOM_MIN_PATTERNS}"
        );
        assert!(
            out.read * 100 >= out.rows * min_read_percent,
            "the dialect read {} of {} patterns {engine} reads, under {min_read_percent}%",
            out.read,
            out.rows
        );
    }

    /// Assert the refusals are the hints that contain each needle, with the
    /// row counts given, and no others. A needle with no rows isn't in the
    /// refusals.
    pub(super) fn assert_hints(out: &Outcome, expected: &[(&str, usize)]) {
        let hints = out.hints();
        let expected: Vec<(&str, usize)> =
            expected.iter().copied().filter(|(_, n)| *n > 0).collect();
        let got: Vec<(&str, usize)> = hints
            .iter()
            .map(|(hint, n)| {
                let needle = expected
                    .iter()
                    .find(|(needle, _)| hint.contains(needle))
                    .map_or(hint.as_str(), |(needle, _)| *needle);
                (needle, *n)
            })
            .collect();
        let mut want = expected;
        want.sort_unstable();
        let mut got = got;
        got.sort_unstable();
        assert_eq!(got, want, "refusals by name");
    }

    /// The rows of a possessive fixture: `scripts/dialect_oracle.py`'s operands
    /// times quantifiers times two tails, and three more.
    const POSSESSIVE_ROWS: usize = 7 * 8 * 2 + 3;

    /// Assert an engine's possessive fixture reads as the engine does on the
    /// backtracking tier, refusing only the rows `refused` names, and is
    /// refused without that tier.
    pub(super) fn check_possessive(
        text: &str,
        build: &dyn Fn(&str, &str) -> Result<StrMatcher, BuildError>,
        engine: &str,
        refused: &[(&str, usize)],
    ) {
        let out = check(text, build, engine);
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, POSSESSIVE_ROWS, "rows {engine} reads");
        assert_eq!(out.skipped, 0, "each read row ran on every haystack");
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        assert_hints(&out, refused);
        #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
        assert!(
            out.refused.len() == POSSESSIVE_ROWS
                && out.refused.iter().all(|r| {
                    r.contains("backtracking") || refused.iter().any(|(n, _)| r.contains(n))
                }),
            "{:?}",
            out.refused
        );
    }

    /// The last path segment of a row's source, enough to name it.
    fn short(source: &str) -> &str {
        source.rsplit('/').next().unwrap()
    }

    /// Check every row of `text` against what `build` makes of its pattern
    /// and flags.
    pub(super) fn check(
        text: &str,
        build: &dyn Fn(&str, &str) -> Result<StrMatcher, BuildError>,
        engine: &str,
    ) -> Outcome {
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let (meta, rows) = rows.split_last().expect("a fixture has a metadata row");
        let hays: Vec<&str> = meta["hays"]
            .as_array()
            .expect("the last row lists the haystacks")
            .iter()
            .map(|h| h.as_str().unwrap())
            .collect();
        assert!(!hays.is_empty(), "the fixture has no haystacks");
        let mut out = Outcome::default();
        for row in rows {
            check_row(row, &hays, build, engine, &mut out);
        }
        out
    }

    fn check_row(
        row: &serde_json::Value,
        hays: &[&str],
        build: &dyn Fn(&str, &str) -> Result<StrMatcher, BuildError>,
        engine: &str,
        out: &mut Outcome,
    ) {
        let pattern = row["pattern"].as_str().unwrap();
        let flags = row["flags"].as_str().unwrap_or_default();
        let attempt =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(pattern, flags)));
        let Ok(result) = attempt else {
            out.wrong.push(format!("{pattern:?}: panics"));
            return;
        };
        let Some(want) = row.get("matches") else {
            match result {
                Ok(_) => out
                    .wrong
                    .push(format!("{pattern:?}: builds where {engine} throws")),
                Err(_) => out.both_refuse += 1,
            }
            return;
        };
        out.rows += 1;
        let want = want.as_array().unwrap();
        if want.len() != hays.len() {
            out.wrong.push(format!(
                "{pattern:?}: {} answers for {} haystacks",
                want.len(),
                hays.len()
            ));
            return;
        }
        let m = match result {
            Ok(m) => m,
            Err(BuildError::Dialect { hint, .. }) => {
                let source = short(row["source"].as_str().unwrap());
                out.refused.push(format!("{source} {hint}"));
                return;
            }
            // strmatch refuses a pattern that is empty once its flags are
            // read, in every dialect.
            Err(BuildError::Empty) => {
                let source = short(row["source"].as_str().unwrap());
                out.refused.push(format!("{source} empty pattern"));
                return;
            }
            Err(e) => {
                out.wrong.push(format!("{pattern:?}: refused unnamed: {e}"));
                return;
            }
        };
        let mut compared = 0;
        let mut same = true;
        for (hay, want) in hays.iter().zip(want) {
            let Some(want) = spans(want) else {
                out.skipped += 1;
                continue;
            };
            compared += 1;
            let found = std::panic::catch_unwind(|| {
                m.find_iter(hay.as_bytes())
                    .map(|g| (g.start, g.end))
                    .collect::<Vec<_>>()
            });
            match found {
                Ok(found) if found == want => {}
                Ok(found) => {
                    same = false;
                    out.wrong.push(format!(
                        "{pattern:?} on {hay:?}: grippo {found:?}, {engine} {want:?}"
                    ));
                }
                Err(_) => {
                    same = false;
                    out.wrong.push(format!("{pattern:?} on {hay:?}: panics"));
                }
            }
        }
        out.compared += compared;
        if same && compared > 0 {
            out.read += 1;
        }
    }
}

/// The Java dialect held to `java.util.regex` itself: the rows
/// `scripts/dialect_oracle.py` writes from a pinned JDK.
mod java_oracle {
    use super::engine_rows::{Outcome, check};
    use super::*;

    fn build(pattern: &str) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder().dialect(Dialect::Java);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(pattern)
    }

    fn check_java(text: &str) -> Outcome {
        check(text, &|pattern, _| build(pattern), "Java")
    }

    /// Possessive group repeats, whose iterations Java makes atomic. The
    /// dialect-run pattern holds `(?m:`, which the Java reader refuses.
    #[test]
    fn possessive_repeats_read_as_the_jdk_does() {
        super::engine_rows::check_possessive(
            include_str!("../../../../../../tests/fixtures/dialect/possessive_java.jsonl"),
            &|pattern, _| build(pattern),
            "Java",
            &[("drop the m flag", 1)],
        );
    }

    /// Java regexes from Apache-2.0 projects and our flag-scope rows, each
    /// read as the JDK reads it on every haystack or refused by name. The
    /// refusals depend on whether the backtracking tier is built.
    #[test]
    fn the_real_pattern_corpus_reads_as_the_jdk_does() {
        let out = check_java(include_str!(
            "../../../../../../tests/fixtures/dialect/java.jsonl"
        ));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        let mut refused = out.refused.clone();
        refused.sort();
        eprintln!(
            "read {} of {}, refused {}, both refuse {}, compared {}, skipped {}\n{}",
            out.read,
            out.rows,
            out.refused.len(),
            out.both_refuse,
            out.compared,
            out.skipped,
            refused.join("\n")
        );
        let mut want: Vec<String> = ALWAYS_REFUSED
            .iter()
            .chain(FEATURE_REFUSED)
            .map(|(source, hint)| format!("{source} {hint}"))
            .collect();
        want.sort();
        assert_eq!(refused, want);
        assert_eq!(out.rows, CORPUS_ROWS, "rows Java reads");
        assert_eq!(
            out.read + out.refused.len(),
            out.rows,
            "each row read or refused"
        );
        assert_eq!(out.skipped, 0, "every corpus span has a UTF-8 offset");
        assert_eq!(
            out.compared,
            out.read * CORPUS_HAYS,
            "each read row ran on every haystack"
        );
    }

    /// The answers for random patterns a run of the engine wrote, when
    /// `GRIPPO_DIALECT_JAVA_FIXTURE` names the file. A short file, or one
    /// the dialect reads too little of to prove anything, fails.
    #[test]
    fn random_patterns_read_as_the_jdk_does() {
        let Ok(path) = std::env::var("GRIPPO_DIALECT_JAVA_FIXTURE") else {
            eprintln!("GRIPPO_DIALECT_JAVA_FIXTURE is unset: no random patterns checked");
            return;
        };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let out = check_java(&text);
        eprintln!(
            "read {} of {}, refused {}, both refuse {}, compared {}, skipped {}",
            out.read,
            out.rows,
            out.refused.len(),
            out.both_refuse,
            out.compared,
            out.skipped
        );
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        let patterns = out.rows + out.both_refuse;
        assert!(
            patterns >= RANDOM_MIN_PATTERNS,
            "{path} holds {patterns} patterns, under {RANDOM_MIN_PATTERNS}"
        );
        assert!(
            out.read * 100 >= out.rows * RANDOM_MIN_READ_PERCENT,
            "the dialect read {} of {} patterns Java reads, under {RANDOM_MIN_READ_PERCENT}%",
            out.read,
            out.rows
        );
    }

    /// The corpus rows Java reads.
    const CORPUS_ROWS: usize = 164;

    /// The haystacks each corpus row runs on.
    const CORPUS_HAYS: usize = 20;

    /// The fewest patterns a random fixture holds.
    const RANDOM_MIN_PATTERNS: usize = 500;

    /// The least share of the random patterns Java reads that the dialect
    /// reads too, below which a regression refusing too much would hide.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const RANDOM_MIN_READ_PERCENT: usize = 20;
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const RANDOM_MIN_READ_PERCENT: usize = 5;

    /// The corpus rows the dialect refuses whatever the features.
    const ALWAYS_REFUSED: &[(&str, &str)] = &[
        (
            "EmailValidator.java#L49",
            "Java's (?i) folds ASCII alone: only a (?i) on its own at the start of the pattern \
             is read, so move the flag there",
        ),
        ("regression:linebreak-in-group", dialect::LINEBREAK_REPEATED),
        (
            "Duration.java#L67",
            "Java's \\G, the end of the last match, isn't read",
        ),
        (
            "Namespace.java#L32",
            "Java's (?U) makes the classes Unicode, where the regex crate's swaps greed: build \
             without the Java dialect and write the classes as wanted",
        ),
    ];

    /// With the backtracking tier, a `(?i)` that reaches it is refused.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const FEATURE_REFUSED: &[(&str, &str)] = &[
        ("DomainNameUtil.java#L36", FOLD_ON_BACKTRACKING),
        ("DomainNameUtil.java#L43", FOLD_ON_BACKTRACKING),
    ];

    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const FOLD_ON_BACKTRACKING: &str = "the backtracking tier folds case by Unicode, where \
         Java's (?i) folds ASCII alone: drop the (?i), or the construct that needs backtracking";

    /// Without it, every construct that needs it is refused.
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const FEATURE_REFUSED: &[(&str, &str)] = &[
        ("DomainValidator.java#L171", dialect::ATOMIC),
        ("DomainValidator.java#L187", dialect::ATOMIC),
        ("DomainNameUtil.java#L36", dialect::POSSESSIVE),
        ("DomainNameUtil.java#L43", dialect::POSSESSIVE),
        ("regression:flag-in-group", dialect::LOOKAROUND),
        ("regression:flag-in-capture", dialect::LOOKAROUND),
        ("regression:flag-ends-with-group", dialect::LOOKAROUND),
        ("regression:flag-off-in-group", dialect::LOOKAROUND),
        ("regression:flag-across-branches", dialect::LOOKAROUND),
        ("regression:scoped-flag-in-group", dialect::LOOKAROUND),
        ("regression:boundary-lookahead", dialect::LOOKAROUND),
        ("regression:boundary-lookbehind", dialect::LOOKAROUND),
        ("regression:boundary-not", dialect::LOOKAROUND),
        ("regression:boundary-possessive", dialect::POSSESSIVE),
    ];
}

/// The PCRE2 dialect held to pcre2test: the rows `scripts/dialect_oracle.py`
/// writes from it in UTF mode.
mod pcre2_oracle {
    use super::engine_rows::{Outcome, check};
    use super::*;

    fn build(pattern: &str, flags: &str) -> Result<StrMatcher, BuildError> {
        let text = if flags.is_empty() {
            pattern.to_owned()
        } else {
            format!("(?{flags}){pattern}")
        };
        let builder = StrMatcher::builder().dialect(Dialect::Pcre);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(&text)
    }

    fn check_pcre2(text: &str) -> Outcome {
        check(text, &build, "pcre2test")
    }

    /// Patterns from public MIT and BSD code, each read as pcre2test reads
    /// it on every haystack or refused by name.
    #[test]
    fn the_real_pattern_corpus_reads_as_pcre2test_does() {
        let out = check_pcre2(include_str!(
            "../../../../../../tests/fixtures/dialect/pcre2.jsonl"
        ));
        eprintln!("refused:\n{}", out.refused.join("\n"));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, CORPUS_ROWS, "rows pcre2test reads");
        assert_eq!(out.both_refuse, 0, "rows pcre2test throws on");
        assert_eq!(out.read, CORPUS_READ, "rows read");
        assert_eq!(out.refused.len(), CORPUS_ROWS - CORPUS_READ, "rows refused");
        assert_eq!(out.skipped, 0, "every span has a UTF-8 offset");
        assert_eq!(
            out.compared,
            out.read * CORPUS_HAYS,
            "each read row ran on every haystack"
        );
        super::engine_rows::assert_hints(&out, CORPUS_REFUSED);
    }

    /// The corpus rows.
    const CORPUS_ROWS: usize = 407;

    /// The haystacks each row runs on.
    const CORPUS_HAYS: usize = 27;

    /// The rows read, which depend on whether the backtracking tier is built.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_READ: usize = 402;
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_READ: usize = 314;

    /// What the refusals name and how many rows each refused.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("PCRE2's \\G", 1),
        ("a backreference under (?i)", 1),
        ("a pattern that can match empty", 1),
        ("a recursion or subroutine call", 2),
    ];
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("PCRE2's \\G", 1),
        ("\\R is atomic", 1),
        ("a `$` followed by more pattern", 1),
        ("a backreference under (?i)", 1),
        ("a backreference, \\1 or \\k<name>,", 2),
        ("a multi-line ^ that may end a match", 2),
        ("a possessive quantifier", 49),
        ("a recursion or subroutine call", 2),
        ("lookaround, (?=...)", 33),
        ("a pattern that can match empty", 1),
    ];

    /// The answers for random patterns a run of the engine wrote, when
    /// `GRIPPO_DIALECT_PCRE2_FIXTURE` names the file.
    #[test]
    fn random_patterns_read_as_pcre2test_does() {
        super::engine_rows::check_random("GRIPPO_DIALECT_PCRE2_FIXTURE", &build, "pcre2test", 30);
    }

    /// Start-anchored class patterns on lines opening on U+017F and U+212A,
    /// which PCRE2's UTF mode folds to s and k under the i flag.
    #[test]
    fn start_classes_fold_case_as_pcre2test_does() {
        let out = check_pcre2(include_str!(
            "../../../../../../tests/fixtures/dialect/casefold_pcre2.jsonl"
        ));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!((out.rows, out.read), (12, 12), "rows read");
        assert_eq!(out.compared, 12 * 14, "each row ran on every haystack");
    }

    /// Possessive group repeats, which PCRE2 reads as one atomic group.
    #[test]
    fn possessive_group_repeats_read_as_pcre2test_does() {
        super::engine_rows::check_possessive(
            include_str!("../../../../../../tests/fixtures/dialect/possessive_pcre2.jsonl"),
            &build,
            "pcre2test",
            &[],
        );
    }

    /// Repeats PCRE2 makes possessive before what shares a character with
    /// them, among those it leaves alone, read as pcre2test reads them.
    #[test]
    fn possessive_repeats_read_as_pcre2test_does() {
        let out = check_pcre2(include_str!(
            "../../../../../../tests/fixtures/dialect/pcre2_possess.jsonl"
        ));
        eprintln!("refused:\n{}", out.refused.join("\n"));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, 117, "rows pcre2test reads");
        assert_eq!(
            out.read + out.refused.len(),
            out.rows,
            "each row read or refused"
        );
        assert_eq!(out.skipped, 0, "each read row ran on every haystack");
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        assert_eq!(out.refused, Vec::<String>::new(), "rows refused");
        // The core tier reads the other 23 rows, and names the tier for these.
        #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
        {
            assert_eq!(out.refused.len(), 94, "rows refused");
            assert!(
                out.refused.iter().all(|r| r.contains("backtracking")),
                "{:?}",
                out.refused
            );
        }
    }
}

/// The JavaScript dialect held to node: the rows `scripts/dialect_oracle.py`
/// writes from `RegExp`.
mod js_oracle {
    use super::engine_rows::{Outcome, check};
    use super::*;

    fn build(pattern: &str, _flags: &str) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder().dialect(Dialect::JavaScript);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(pattern)
    }

    fn check_js(text: &str) -> Outcome {
        check(text, &build, "node")
    }

    /// Start-anchored `/i` patterns on lines opening on U+017F and U+212A,
    /// which `RegExp` without the u flag doesn't fold to s and k.
    #[test]
    fn start_classes_fold_case_as_node_does() {
        let out = check_js(include_str!(
            "../../../../../../tests/fixtures/dialect/casefold_js.jsonl"
        ));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!((out.rows, out.read), (4, 4), "rows read");
        assert_eq!(out.compared, 4 * 14, "each row ran on every haystack");
    }

    /// Regex literals from public MIT code, each read as `RegExp` reads it on
    /// every haystack or refused by name.
    #[test]
    fn the_real_pattern_corpus_reads_as_node_does() {
        let out = check_js(include_str!(
            "../../../../../../tests/fixtures/dialect/js.jsonl"
        ));
        eprintln!("refused:\n{}", out.refused.join("\n"));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, CORPUS_ROWS, "rows node reads");
        assert_eq!(out.both_refuse, 0, "rows node throws on");
        assert_eq!(out.read, CORPUS_READ, "rows read");
        assert_eq!(out.refused.len(), CORPUS_ROWS - CORPUS_READ, "rows refused");
        assert_eq!(
            out.compared + out.skipped,
            out.read * CORPUS_HAYS,
            "each read row ran on every haystack, or has none for one"
        );
        super::engine_rows::assert_hints(&out, CORPUS_REFUSED);
    }

    /// The corpus rows.
    const CORPUS_ROWS: usize = 350;

    /// The haystacks each row runs on.
    const CORPUS_HAYS: usize = 27;

    /// The rows read, which depend on whether the backtracking tier is built.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_READ: usize = 337;
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_READ: usize = 322;

    /// What the refusals name and how many rows each refused.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("a \\u surrogate escape", 2),
        ("may not have taken part", 3),
        ("a backreference under the i flag", 1),
        ("a group repeated more than once that can match empty", 2),
        (
            "a capture group inside a repeat that some iteration may not set",
            5,
        ),
    ];
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("a \\u surrogate escape", 2),
        ("may not have taken part", 3),
        ("a backreference under the i flag", 1),
        ("a group repeated more than once that can match empty", 2),
        (
            "a capture group inside a repeat that some iteration may not set",
            5,
        ),
        ("a backreference, \\1 or \\k<name>,", 3),
        ("lookaround, (?=...)", 12),
    ];

    /// The answers for random patterns a run of the engine wrote, when
    /// `GRIPPO_DIALECT_JS_FIXTURE` names the file.
    #[test]
    fn random_patterns_read_as_node_does() {
        super::engine_rows::check_random("GRIPPO_DIALECT_JS_FIXTURE", &build, "node", 30);
    }
}

/// The replacement forms held to their own engines: the rows
/// `scripts/dialect_oracle.py` writes from node's `String.replace`, `CPython`'s
/// `re.sub` and GNU sed's `s`.
mod replace_oracle {
    use super::*;

    /// What a set of replacement rows came to.
    #[derive(Default)]
    struct Outcome {
        /// Rows the engine reads.
        rows: usize,
        /// Rows read with the engine's output on every haystack.
        read: usize,
        /// Rows the engine fails on that the reader fails on too.
        both_fail: usize,
        /// Rows the engine reads that the reader refuses: source and error.
        refused: Vec<String>,
        /// Every difference from the engine.
        wrong: Vec<String>,
    }

    fn build_js(pattern: &str, _flags: &str) -> Result<StrMatcher, BuildError> {
        StrMatcher::builder()
            .dialect(Dialect::JavaScript)
            .build(pattern)
    }

    fn build_rust(pattern: &str, flags: &str) -> Result<StrMatcher, BuildError> {
        let text = if flags.contains('i') {
            format!("(?i){pattern}")
        } else {
            pattern.to_owned()
        };
        StrMatcher::builder().build(&text)
    }

    fn check(
        text: &str,
        syntax: ReplaceSyntax,
        build: fn(&str, &str) -> Result<StrMatcher, BuildError>,
    ) -> Outcome {
        let mut out = Outcome::default();
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let (_meta, rows) = rows.split_last().expect("a fixture has a metadata row");
        for row in rows {
            let pattern = row["pattern"].as_str().unwrap();
            let flags = row["flags"].as_str().unwrap_or_default();
            let template = row["template"].as_str().unwrap();
            let source = row["source"].as_str().unwrap().rsplit('/').next().unwrap();
            let name = format!("{source} {pattern:?} {template:?}");
            let Ok(m) = build(pattern, flags) else {
                out.wrong.push(format!("{name}: the pattern doesn't build"));
                continue;
            };
            let read = m.try_replacement(template, syntax);
            if row.get("out").is_none() {
                match read {
                    Err(_) => out.both_fail += 1,
                    Ok(_) => out
                        .wrong
                        .push(format!("{name}: reads where the engine fails")),
                }
                continue;
            }
            out.rows += 1;
            let rep = match read {
                Ok(rep) => rep,
                Err(e) => {
                    out.refused.push(format!("{name}: {e}"));
                    continue;
                }
            };
            let hays = row["hays"].as_array().unwrap();
            let want = row["out"].as_array().unwrap();
            let mut same = true;
            for (hay, want) in hays.iter().zip(want) {
                let hay = hay.as_str().unwrap();
                let want = want.as_str().unwrap();
                let got = if flags.contains('g') {
                    m.replace_all_str(hay, &rep)
                } else {
                    m.replace_str(hay, &rep)
                };
                if got != want {
                    same = false;
                    out.wrong.push(format!(
                        "{name} on {hay:?}: grippo {got:?}, engine {want:?}"
                    ));
                }
            }
            if same {
                out.read += 1;
            }
        }
        out
    }

    fn report(label: &str, out: &Outcome) {
        eprintln!(
            "{label}: read {} of {}, refused {}, both fail {}",
            out.read,
            out.rows,
            out.refused.len(),
            out.both_fail
        );
        for line in &out.refused {
            eprintln!("refused {line}");
        }
    }

    macro_rules! replace_tests {
        ($corpus:ident, $random:ident, $file:literal, $var:literal, $syntax:expr, $build:expr, $refused:expr) => {
            #[test]
            fn $corpus() {
                let out = check(
                    include_str!(concat!("../../../../../../tests/fixtures/dialect/", $file)),
                    $syntax,
                    $build,
                );
                report($file, &out);
                assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
                assert_eq!(out.refused.len(), $refused, "{}", out.refused.join("\n"));
            }

            /// The rows of a random run of the engine, when the environment
            /// variable names the file.
            #[test]
            fn $random() {
                let Ok(path) = std::env::var($var) else {
                    eprintln!("{} is unset: no random templates checked", $var);
                    return;
                };
                let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
                let out = check(&text, $syntax, $build);
                report($var, &out);
                assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
                assert!(
                    out.rows + out.both_fail >= 500,
                    "{path} holds under 500 rows"
                );
            }
        };
    }

    replace_tests!(
        javascript_templates_read_as_node_does,
        random_javascript_templates_read_as_node_does,
        "replace_js.jsonl",
        "GRIPPO_DIALECT_REPLACE_JS_FIXTURE",
        ReplaceSyntax::JavaScript,
        build_js,
        0
    );
    replace_tests!(
        python_templates_read_as_cpython_does,
        random_python_templates_read_as_cpython_does,
        "replace_python.jsonl",
        "GRIPPO_DIALECT_REPLACE_PYTHON_FIXTURE",
        ReplaceSyntax::Python,
        build_rust,
        0
    );
    replace_tests!(
        sed_templates_read_as_gnu_sed_does,
        random_sed_templates_read_as_gnu_sed_does,
        "replace_sed.jsonl",
        "GRIPPO_DIALECT_REPLACE_SED_FIXTURE",
        ReplaceSyntax::Sed,
        build_rust,
        8
    );
}

/// PCRE2 read as pcre2test reads it: each answer is what pcre2test gave in
/// UTF mode, byte offsets into the UTF-8 haystack.
mod pcre2_dialect {
    use super::*;

    fn pcre2(pattern: &str) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder().dialect(Dialect::Pcre);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(pattern)
    }

    fn spans(pattern: &str, hay: &str) -> Vec<(usize, usize)> {
        let m = pcre2(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
        m.find_iter(hay.as_bytes())
            .map(|g| (g.start, g.end))
            .collect()
    }

    #[test]
    fn reads_pcre2_syntax() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (r"\d+", "a1\u{663} 22", &[(1, 2), (5, 7)]),
            (r"\w+", "caf\u{e9} x", &[(0, 3), (6, 7)]),
            (r"\s+", "a\u{a0} \u{2003}b", &[(3, 4)]),
            (r"\bfoo\b", "foo \u{e9}foo foo_", &[(0, 3), (6, 9)]),
            ("(?i)k", "K\u{212a}", &[(0, 1), (1, 4)]),
            (
                r"(?i)\p{Lu}",
                "aB\u{e9}\u{c9}",
                &[(0, 1), (1, 2), (2, 4), (4, 6)],
            ),
            (r"\p{Greek}+", "ab\u{3b1}\u{3b2}c", &[(2, 6)]),
            (r"\h+\v", "a \t\n b\u{2028}", &[(1, 4)]),
            ("a$", "a\n", &[(0, 1)]),
            (r"a\Z", "a\n\n", &[]),
            ("a{,}", "aa a{,}", &[(3, 7)]),
            ("a{ , }", "aa a{ , }", &[(3, 9)]),
            ("a{ x}", "aa a{ x}", &[(3, 8)]),
            ("a{2 3}", "aa a{2 3}", &[(3, 9)]),
            (r"a\z", "a\n", &[]),
            ("[[:alpha:]]+", "ab1\u{e9}", &[(0, 2)]),
            ("[[:alpha]+", "ab:[c", &[(0, 1), (2, 4)]),
            ("[[:a[:digit:]]+", "[:a1x", &[(0, 4)]),
            (r"(?i)[\Qab\E]+", "ABc", &[(0, 2)]),
            (r"(?i)[^\Qk\E]", "kK\u{212a}x", &[(5, 6)]),
            (r"[\Q\E^\Qa\E]", "^ab", &[(0, 1), (2, 3)]),
            (r"[^\E]a]+", "]ab", &[(2, 3)]),
            (r"[a\Q\E-\Ez]+", "am-z", &[(0, 2), (3, 4)]),
            (r"[a-\E]+", "am-", &[(0, 1), (2, 3)]),
            (r"[\d-\E]+", "1-a", &[(0, 2)]),
            (r"[\Qab\E-\E]+", "ab-c", &[(0, 3)]),
            (r"[\Qa\E-z]+", "am-", &[(0, 2)]),
            (r"[a-\Qz\E]+", "am-", &[(0, 2)]),
            (r"[\Q]-a\E]+", "]-ab", &[(0, 3)]),
            (r"[\Q^\Ea]+", "^ab", &[(0, 2)]),
            (r"[^\W\d]+", "ab1_c", &[(0, 2), (3, 5)]),
            ("x*", "axx", &[(0, 0), (1, 3), (3, 3)]),
            (r"\Qa.b\E+", "a.bbb", &[(0, 5)]),
            ("a{2", "a{2", &[(0, 3)]),
            ("[a-]", "a-b", &[(0, 1), (1, 2)]),
            (r"[\w.-]+", "a.b-c d", &[(0, 5), (6, 7)]),
            (r"(?<y>\d{4})-(?<m>\d\d)", "on 2026-12", &[(3, 10)]),
            (r"\x41\x{e9}\o{101}", "A\u{e9}A", &[(0, 4)]),
            (".", "\n\u{2028}", &[(1, 4)]),
            ("(?s).", "\n", &[(0, 1)]),
            (r"\N+", "ab\ncd", &[(0, 2), (3, 5)]),
            (r"(?i)[\x{80}-\x{ff}]", "\u{e9}\u{c9}", &[(0, 2), (2, 4)]),
            (r"\pL\pN", "a1 b2", &[(0, 2), (3, 5)]),
            ("(?x) a b # c d", "abc", &[(0, 2)]),
            ("(?m)^b", "a\nb\n", &[(2, 3)]),
            ("(?m)a$", "a\r\na\n", &[(3, 4)]),
            ("(?m)$", "a\nb\n", &[(1, 1), (3, 3), (4, 4)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// The constructs only the backtracking tier reads, among them a
    /// multi-line `^` that may end a match, which never holds at the end.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn reads_pcre2_syntax_on_the_backtracking_tier() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (r"\R", "a\r\nb\u{2028}c", &[(1, 3), (4, 7)]),
            ("(?m)^$", "a\n\nb\n", &[(2, 2)]),
            ("(?m)^", "a\nb\n", &[(0, 0), (2, 2)]),
            ("(?m)x\n^", "x\ny", &[(0, 2)]),
            ("(?m)a\n^", "a\n", &[]),
            ("(?m)\n^$", "x\n\n", &[(1, 2)]),
            ("a\\b$\n", "a\n", &[(0, 2)]),
            ("(?m)^a\\b(?-m:$)\n", "a\n", &[(0, 2)]),
            (r"(a)\1", "aa a", &[(0, 2)]),
            (r"(?<=\$)\d+", "$12 34", &[(1, 3)]),
            ("a++b", "aab", &[(0, 3)]),
            ("(?>a+)b", "aaab", &[(0, 4)]),
            ("a(?=b)", "ab a", &[(0, 1)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// Everything outside the allowlist fails by name, not by guessing.
    #[test]
    fn refuses_what_it_cant_read() {
        for pattern in [
            r"\G",
            r"\Ka",
            r"\X",
            r"\C",
            r"(?|a|b)",
            "(*UTF)a",
            r"(?R)",
            r"(a)(?1)",
            "(a)(?(1)b|c)",
            r"(?P<n>a)(?P>n)",
            "(?U)a+",
            "(?J)(?<n>a)",
            "(?xx)a",
            "(?n)(a)",
            "a{,3}",
            "a{ 2 }",
            "a{2 }",
            "a{2, 3}",
            "a{2,3\t}",
            "a{2 ,}",
            "a{ ,3}",
            r"\ca\c",
            "[\\d-z]",
            "[z-a]",
            "[[:nosuch:]]",
            "[[:^alph1:]]",
            r"[[:x\]pqr:]]",
            "[:alpha:]",
            "[::]",
            "[.a.]",
            "[[.a.]]",
            r"[\Q\E]",
            r"\p{NoSuchName}",
            r"\8",
            r"\12",
            "a**",
            "^*",
            "(a",
            "a)",
            "[a",
            r"a\",
            r"\x",
            r"\o101",
            "(?<n>a)(?<n>b)",
            r"\k<n>",
            r"\g<1>",
            r"(a)\g{-+1}",
            "(?i)(a)\\1",
            "(?x)a\u{2028}b",
        ] {
            assert!(
                matches!(pcre2(pattern), Err(BuildError::Dialect { .. })),
                "{pattern:?} should be refused by name"
            );
        }
        for (pattern, hint) in [
            (r"\G", "\\G"),
            ("(?|a|b)", "branch reset"),
            ("a{,3}", "no lower count"),
            ("[\\d-z]", "after a class"),
            ("[:alpha:]", "write [[:name:]]"),
            ("[.a.]", "collating element"),
            ("[[=a=]]", "collating element"),
            (r"\x", "\\x needs hex digits"),
        ] {
            let Err(BuildError::Dialect { hint: got, .. }) = pcre2(pattern) else {
                panic!("{pattern:?} should be refused by name");
            };
            assert!(got.contains(hint), "{pattern:?}: {got}");
        }
    }

    /// A pattern whose empty match PCRE2 would retry for a longer one at the
    /// same place is refused, since this reading searches on from the next
    /// character.
    #[test]
    fn refuses_a_pattern_that_pcre2_retries_after_an_empty_match() {
        // (fold, ASCII classes, line end): each reading the check runs on.
        let readings = [
            (false, false, true),
            (true, false, true),
            (false, true, true),
            (false, false, false),
            (true, false, false),
        ];
        let build = |pattern: &str, (fold, ascii, end): (bool, bool, bool)| {
            StrMatcher::builder()
                .dialect(Dialect::Pcre)
                .ascii_case_insensitive(fold)
                .ascii_classes(ascii)
                .java_line_end(end)
                .build(pattern)
        };
        for reading in readings {
            for pattern in ["a*?", "|b", "(?:|b)x?", "x??", "(?:|b)$", r"\d*?$"] {
                assert!(
                    matches!(build(pattern, reading), Err(BuildError::Dialect { hint, .. }) if hint == dialect::EMPTY_RETRY),
                    "{pattern:?} {reading:?}"
                );
            }
            for pattern in ["a*", "(?:b|)", "a*?b", "x?", "(?:b|)$", r"\d*$"] {
                assert!(build(pattern, reading).is_ok(), "{pattern:?} {reading:?}");
            }
        }
    }

    /// The tree a `$` reading leaves once its marks are taken out is the
    /// one the plain reading parses.
    #[test]
    fn a_marked_read_unmarked_is_the_plain_read() {
        use super::dialect::{Reading, Terminators};
        for terminators in [Terminators::Lf, Terminators::Java] {
            for (fold, java_dot) in [(false, false), (true, false), (false, true)] {
                let reading = Reading {
                    fold,
                    java_dot,
                    crlf: false,
                    sets: &[],
                };
                for pattern in [
                    r"([^=]+)=([^;]+)(;|$)",
                    "a$",
                    "$",
                    "(?:a|$)",
                    "x(?:$)",
                    "(a)(?:b$|c$)",
                    r"[^,]+(?:,[^,]+)*$",
                    "(?m)a$",
                    "a.$",
                    "(?i)k$",
                    "no end",
                ] {
                    let Ok(marked) = dialect::parse_marked(pattern, reading) else {
                        panic!("{pattern:?}");
                    };
                    let Ok((plain, _)) = dialect::java_line_ends(marked, terminators) else {
                        continue;
                    };
                    let want = dialect::parse(pattern, reading).unwrap();
                    assert_eq!(plain, want, "{pattern:?} {fold} {java_dot} {terminators:?}");
                }
            }
        }
    }

    /// A repeat ending a group PCRE2 copies for its count is read apart in
    /// each copy. A repeat before the group reads it as one.
    #[test]
    fn refuses_a_repeat_ending_a_copied_group() {
        for pattern in [r"(?:a\S+){2}\h", r"(?:a\h+){1,3}\S", r"(?:a\S+){2,}\h"] {
            assert!(
                matches!(pcre2(pattern), Err(BuildError::Dialect { hint, .. }) if hint.contains("copies for a count")),
                "{pattern:?}"
            );
        }
        for pattern in [r"(?:a\S+)+\h", r"(?:\S+a){2}\h", r"a(?:\h){1,3}"] {
            assert!(pcre2(pattern).is_ok(), "{pattern:?}");
        }
    }

    /// PCRE2 walks from 999 repeats at most, whatever they repeat and
    /// however many a counted group copies, so `\R?` after 998 others is
    /// possessive and after 999 is plain: pcre2test 10.49 gives no match,
    /// then a match.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn a_repeat_past_the_walk_limit_stays_plain() {
        for (repeat, unit) in [(r"\h+a", "\ta"), (r"\d+a", "1a"), ("a+b", "ab")] {
            for (n, matched) in [(998, false), (999, true), (1001, true)] {
                // Written out, and as a group PCRE2 copies for its count, the
                // last copy of `{n,}` ending in a repeating `)`.
                for pattern in [
                    format!(r"{}\R?\s+$", repeat.repeat(n)),
                    format!(r"(?:{repeat}){{{n}}}\R?\s+$"),
                    format!(r"(?:{repeat}){{{n},}}\R?\s+$"),
                ] {
                    let hay = format!("{}\r\n", unit.repeat(n));
                    let m = pcre2(&pattern).unwrap_or_else(|e| panic!("{pattern:.12} {n}: {e}"));
                    let found = m.find_iter(hay.as_bytes()).next().is_some();
                    assert_eq!(found, matched, "{pattern:.12} {n}");
                }
            }
        }
        // A class's walk may take a step or none, so the count is refused.
        let pattern = format!(r"{}\R?\s+$", "[^a]?b".repeat(1000));
        assert!(
            matches!(pcre2(&pattern), Err(BuildError::Dialect { hint, .. }) if hint.contains("999-step")),
            "{pattern:.20}"
        );
        // PCRE2 walks a copied group's copies in turn: the first copies' `\R?`
        // is possessive and pcre2test 10.49 finds no match for 2, 500 or 999.
        // Past the limit later copies stay plain, which one pattern can't
        // write, so 999 is refused. 500 may be refused for its upper bound.
        for (n, built) in [(2, Some(true)), (500, None), (999, Some(false))] {
            let pattern = format!(r"^(?:a+b\R?\s+){{{n}}}$");
            let hay = "ab\r\n".repeat(n);
            match pcre2(&pattern) {
                Ok(m) => {
                    assert_ne!(built, Some(false), "{n}");
                    assert!(m.find_iter(hay.as_bytes()).next().is_none(), "{n}");
                }
                Err(BuildError::Dialect { hint, .. }) => {
                    assert_ne!(built, Some(true), "{n}");
                    assert!(hint.contains("999-step"), "{n}: {hint}");
                }
                Err(e) => panic!("{n}: {e}"),
            }
        }
    }

    /// The same limit decides the core tier: `\h?` before `\S`, which both
    /// read U+180E, is possessive after 998 repeats, so it needs backtracking,
    /// and plain after 999. pcre2test 10.49 gives no match, then a match.
    #[test]
    fn the_core_tier_reads_a_repeat_past_the_walk_limit() {
        let backtracking = cfg!(any(
            feature = "backtracking",
            feature = "format-kv-patterns"
        ));
        for (n, matched) in [(998, false), (999, true), (1001, true)] {
            let hay = format!("{}\u{180e}", "\ta".repeat(n));
            for pattern in [
                format!(r"{}\h?\S$", r"\h+a".repeat(n)),
                format!(r"(?:\h+a){{{n}}}\h?\S$"),
            ] {
                let built = pcre2(&pattern);
                if !backtracking && !matched {
                    assert!(
                        matches!(&built, Err(BuildError::Dialect { hint, .. }) if hint.contains("backtracking")),
                        "{pattern:.12} {n}"
                    );
                    continue;
                }
                let m = built.unwrap_or_else(|e| panic!("{pattern:.12} {n}: {e}"));
                let found = m.find_iter(hay.as_bytes()).next().is_some();
                assert_eq!(found, matched, "{pattern:.12} {n}");
            }
        }
    }

    /// With `crlf` on, a multi-line `^` and `$` read each terminator, as the
    /// option says.
    #[test]
    fn crlf_reads_multi_line_anchors_at_each_terminator() {
        let build =
            |dialect: Dialect, p: &str| StrMatcher::builder().dialect(dialect).crlf(true).build(p);
        for (dialect, pattern, hay, want) in [
            (Dialect::Pcre, "(?m)^b$", "a\r\nb\r\nc", vec![(3, 4)]),
            (Dialect::Pcre, "(?m)a$", "a\r\nb", vec![(0, 1)]),
            (Dialect::Python, "(?m)^b$", "a\r\nb\r\nc", vec![(3, 4)]),
            (Dialect::Python, "(?m)a$", "a\ra\r\nb", vec![(0, 1), (2, 3)]),
        ] {
            let m = build(dialect, pattern).unwrap_or_else(|e| panic!("{pattern:?}: {e}"));
            let got: Vec<(usize, usize)> = m
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(got, want, "{pattern:?} on {hay:?}");
        }
    }

    /// With `crlf` on, a `^` that may end a match takes a lone `\r` as a line
    /// end, and not the `\r` of a `\r\n`.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn crlf_reads_a_caret_on_the_backtracking_tier() {
        let m = StrMatcher::builder()
            .dialect(Dialect::Pcre)
            .crlf(true)
            .backtracking(true)
            .build(r"(?m)^\b")
            .unwrap_or_else(|e| panic!("{e}"));
        for (hay, want) in [("a\rb", [(0, 0), (2, 2)]), ("a\r\nb", [(0, 0), (3, 3)])] {
            let got: Vec<(usize, usize)> = m
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(got, want, "{hay:?}");
        }
    }

    /// The fallback swaps only a real `(?-u:\b)` group: never the same bytes
    /// spelled across an escaped `(`, and still one after a `[` in an x-flag
    /// comment.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn the_fallback_swaps_only_boundary_groups() {
        for (pattern, hay, want) in [
            (r"(\(?-u:\b)(?=x)", "(-u:x", (0, 4)),
            ("(?x)# [\n(?-u:\\b)(?=x)", " x", (1, 1)),
            ("(?x)( ?-x)#(?-u:\\b)(?=x)", "#x", (0, 1)),
            ("(?x)(\t# (\n?-u:\\b)(?=x)", " x", (1, 1)),
            // fancy-regex reads x-flag space after `[` and a `#` in a class
            // as literals.
            ("(?x)[ ](?-u:\\b)(?=x)", " x", (0, 1)),
            ("(?x)[#](?-u:\\b)(?=x)", "#x", (0, 1)),
            // A flag holds from where it sits in its run, and `(?#...)` ends
            // at its first `)` not escaped, in any mode.
            ("(?x)(? -x)#(?-u:\\b)(?=x)", "#x", (0, 1)),
            ("(?x)(? -x)#[\n(?-u:\\b)]x(?=y)", "#\nxy", (0, 3)),
            ("(?x)(?# a )(?-u:\\b)(?=x)", " x", (1, 1)),
            (r"(?#(?-u:\b)x(?=y)", "xy", (0, 1)),
            (r"(?#\))(?-u:\b)(?=x)", " x", (1, 1)),
        ] {
            let m = StrMatcher::builder()
                .backtracking(true)
                .build(pattern)
                .unwrap_or_else(|e| panic!("{pattern:?}: {e}"));
            let got: Vec<(usize, usize)> = m
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(got, [want], "{pattern:?} on {hay:?}");
        }
    }

    /// fancy-regex reads a group's name to its closing byte, so the fallback
    /// swaps nothing inside it.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn the_fallback_swap_leaves_group_names_as_written() {
        let name = r"a(?-u:\b)b";
        for (pattern, hay, want) in [
            (r"(?<a(?-u:\b)b>x)(?=y)", "xy", (0, 1)),
            (r"(?'a(?-u:\b)b'x)(?=y)", "xy", (0, 1)),
            (r"(?P<a(?-u:\b)b>x)(?=y)", "xy", (0, 1)),
        ] {
            let m = StrMatcher::builder()
                .backtracking(true)
                .build(pattern)
                .unwrap_or_else(|e| panic!("{pattern:?}: {e}"));
            assert!(
                m.group_names().any(|n| n == Some(name)),
                "{pattern:?} lost its group name"
            );
            let got: Vec<(usize, usize)> = m
                .find_iter(hay.as_bytes())
                .map(|g| (g.start, g.end))
                .collect();
            assert_eq!(got, [want], "{pattern:?} on {hay:?}");
        }
    }

    #[test]
    fn without_the_backtracking_tier_it_names_the_tier() {
        let build = |p: &str| StrMatcher::builder().dialect(Dialect::Pcre).build(p);
        for pattern in ["a++", "(?>a)", "(?<=a)b", "(a)\\1", r"\R", "(?m)a\n^"] {
            assert!(
                matches!(build(pattern), Err(BuildError::Dialect { hint, .. }) if hint.contains("backtracking")),
                "{pattern:?}"
            );
        }
    }
}

/// JavaScript read as `RegExp` reads it, a `/source/flags` literal or a bare
/// source: each answer is what node gave, byte offsets into the UTF-8
/// haystack.
mod js_dialect {
    use super::*;

    fn js(pattern: &str) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder().dialect(Dialect::JavaScript);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(pattern)
    }

    fn spans(pattern: &str, hay: &str) -> Vec<(usize, usize)> {
        let m = js(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
        m.find_iter(hay.as_bytes())
            .map(|g| (g.start, g.end))
            .collect()
    }

    #[test]
    fn reads_javascript_syntax() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (r"/\d+/", "a1\u{663} 22", &[(1, 2), (5, 7)]),
            (r"/\w+/", "caf\u{e9} x", &[(0, 3), (6, 7)]),
            (r"/\s+/", "a\u{a0}\u{feff}\u{2003}b\u{85}", &[(1, 9)]),
            (r"/\bfoo\b/", "foo \u{e9}foo foo_", &[(0, 3), (6, 9)]),
            ("/k/i", "K\u{212a}", &[(0, 1)]),
            ("/k/iu", "K\u{212a}", &[(0, 1), (1, 4)]),
            ("/[a-z]+/i", "ABC\u{e9}", &[(0, 3)]),
            ("/\u{e9}/i", "\u{e9}\u{c9}", &[(0, 2), (2, 4)]),
            ("/./", "a\n\r\u{2028}b", &[(0, 1), (6, 7)]),
            ("/./s", "\n", &[(0, 1)]),
            ("/a$/", "a\n", &[]),
            (r"/(?<y>\d{4})-(?<m>\d\d)/", "on 2026-12", &[(3, 10)]),
            (r"/\p{L}+/u", "ab\u{e9}\u{3042} 1", &[(0, 7)]),
            (r"/\u{1F600}/u", "x\u{1f600}", &[(1, 5)]),
            ("/[^]/", "a", &[(0, 1)]),
            ("/[]/", "a", &[]),
            ("/a{2}/", "aaa", &[(0, 2)]),
            ("/{/", "a{b", &[(1, 2)]),
            ("/x*/", "axx", &[(0, 0), (1, 3), (3, 3)]),
            (r"/\cJ/", "\n", &[(0, 1)]),
            (r"/[\b]/", "\u{8}", &[(0, 1)]),
            // A text that doesn't start with a slash is a bare source.
            (r"\d+", "a12", &[(1, 3)]),
            (r"[/]", "a/", &[(1, 2)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// Text is read as characters, never UTF-16 units: a character past U+FFFF
    /// is one `.` here, and `RegExp` without `u` reads it as two.
    #[test]
    fn a_character_past_the_bmp_is_one_unit_not_two() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            ("/^.$/", "\u{1f600}", &[(0, 4)]),
            ("/^.$/u", "\u{1f600}", &[(0, 4)]),
            ("/^..$/", "\u{1f600}", &[]),
            ("/^[^a]$/", "\u{1f600}", &[(0, 4)]),
            (r"/^\S$/", "\u{1f600}", &[(0, 4)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// The constructs only the backtracking tier reads.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn reads_javascript_syntax_on_the_backtracking_tier() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            ("/^b/m", "a\nb\rb\u{2028}b", &[(2, 3), (4, 5), (8, 9)]),
            ("/a$/m", "a\r\na\u{2028}", &[(0, 1), (3, 4)]),
            (r"/(a)\1/", "aa a", &[(0, 2)]),
            (r"/(?<=\$)\d+/", "$12 34", &[(1, 3)]),
            ("/a(?=b)/", "ab a", &[(0, 1)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    #[test]
    fn refuses_what_it_cant_read() {
        for pattern in [
            "/a/y",
            "/a/v",
            "/a/gg",
            "/a/x",
            "/abc",
            "//",
            "/a/b/",
            "/a b",
            "/a\nb/",
            "/a\\\rb/",
            "/[\u{2028}]/",
            "/a\u{2029}b/i",
            r"/\a/",
            r"/\p{L}/",
            r"/\-/u",
            r"/\_/u",
            r"/\u{41}/",
            r"/\xZ/",
            r"/\u00/",
            r"/\uD83D/",
            r"/[\d-x]/",
            r"/[a-\d]/",
            r"/[z-a]/",
            r"/\1/",
            r"/\k<n>/",
            r"/(?<n>a)\k<m>/",
            "/(?i:a)/",
            "/(?<n>a)(?<n>b)/",
            "/a{2,1}/",
            "/{/u",
            "/a**/",
            "/^*/",
            r"/\b+/",
            "/(?=a)*/",
            "/(a",
            "/a)/",
            "/[a/",
            "/a\\/",
            r"/\p{Foo}/u",
            "/\u{1f600}+/",
            "/[\u{1f600}]/",
            r"/\b/iu",
            r"/(a)\1/i",
            "/(?<=(a))b/",
            r"/(a)|\1/",
        ] {
            assert!(
                matches!(js(pattern), Err(BuildError::Dialect { .. })),
                "{pattern:?} should be refused by name"
            );
        }
        for (pattern, hint) in [
            ("/a/y", "the y flag"),
            ("/a/v", "the v flag"),
            (r"/\a/", "no escape for"),
            (r"/[\d-x]/", "after a class"),
            (r"/(a)|\1/", "may not have taken part"),
            ("/(?i:a)/", "flag modifier"),
        ] {
            let Err(BuildError::Dialect { hint: got, .. }) = js(pattern) else {
                panic!("{pattern:?} should be refused by name");
            };
            assert!(got.contains(hint), "{pattern:?}: {got}");
        }
    }

    /// A search resumes where the last match ended, so an empty match may sit
    /// there, as `lastIndex` leaves it. A pattern with an impossible class
    /// still iterates that way.
    #[test]
    fn an_empty_match_may_follow_a_match() {
        let pattern = "/(\\D|[\\u00e9-\\u00ff](?<g>\u{17f}{1,2}?[\\w-][]a]))? *?/";
        assert_eq!(
            spans(pattern, "1*1\r!"),
            [(0, 0), (1, 2), (2, 2), (3, 4), (4, 5), (5, 5)]
        );
        assert_eq!(spans(pattern, "1\u{2000}"), [(0, 0), (1, 4), (4, 4)]);
        assert_eq!(spans("/a*/", "baab"), [(0, 0), (1, 3), (3, 3), (4, 4)]);
    }

    /// JavaScript rejects an iteration of a repeated group that matches nothing
    /// and backtracks into a longer one, and clears the captures inside a group
    /// at each iteration, which the other engines don't do. Each read pattern
    /// gives node 24's groups.
    #[test]
    fn refuses_a_repeat_javascript_runs_differently() {
        let mut empty = vec![
            r"/(\.x+|(\v*\B^[^a-z]*?))*/",
            r"/(?<g>\B|[é-ÿ])*./s",
            "/(a*)+/",
            "/(?:a?){2,}/",
            "/(a*?){1,3}/",
            r"/(?![\b][\d.] $|[é-ÿ].s+?\w*)(?:(?:[abc]??)?)/",
            "/(?:a??)?/",
            "/(|a)?/",
            "/(?:a*|b)?/",
            "/(?:a?b??)?/",
            "/(a*?)??/",
            "/(?:[]?|a)?/",
        ];
        let mut reset = vec![
            "/(a*)?/",
            "/(?:(a*))?/",
            r"/(\d*)??/",
            "/(?:(a)|b)+/",
            "/(x(y)?)+/",
        ];
        let mut read: Vec<(&str, &str, Vec<Option<(usize, usize)>>)> = vec![
            ("/(?:a?|$)?/", "a", vec![Some((0, 1))]),
            (r"/(\d+,)*/", "1,2,", vec![Some((0, 4)), Some((2, 4))]),
            ("/(a|b)*/", "ab", vec![Some((0, 2)), Some((1, 2))]),
            ("/(foo)?/", "bar", vec![Some((0, 0)), None]),
            ("/(a+)?/", "b", vec![Some((0, 0)), None]),
            ("/(a*){2}/", "aa", vec![Some((0, 2)), Some((2, 2))]),
            ("/(?:a|)?/", "a", vec![Some((0, 1))]),
            ("/(?:a*?b|c?)?/", "aaab", vec![Some((0, 4))]),
        ];
        if cfg!(any(
            feature = "backtracking",
            feature = "format-kv-patterns"
        )) {
            empty.extend([r"/(a)(?:\1??)?/", r"/(?=((?:a??)?))\1/", "/(?=(a??)?)/"]);
            reset.extend([
                "/(?:(?=(a)))?/",
                r"/(x)(?:(?=(a)?)(?:a|\1))+/",
                "/(?:(?=(a)|b)[ab])+/",
                "/(?:(?=(?=(a)|b))[ab])+/",
                r"/(x)(?:(?!(a))\1)+/",
                "/(?:(?=(?=(a)))a)+/",
                r"/(?:(?=(a+))a)+\1/",
            ]);
            read.extend([
                (r"/(a)(?:\1|b)?/", "aa", vec![Some((0, 2)), Some((0, 1))]),
                (r"/(.)\1+/", "aab", vec![Some((0, 2)), Some((0, 1))]),
                (r"/(a)\1?/", "aa", vec![Some((0, 2)), Some((0, 1))]),
                // A lookahead every iteration runs, which sets its captures again each time.
                ("/(?:(?=(a))a)+/", "aab", vec![Some((0, 2)), Some((1, 2))]),
                (
                    "/(?:(?=([ab]+))a)+/",
                    "aab",
                    vec![Some((0, 2)), Some((1, 3))],
                ),
                (
                    r"/(?:(?=(\w+?)(,|$))\w)+/",
                    "ab,c",
                    vec![Some((0, 2)), Some((1, 2)), Some((2, 3))],
                ),
                // One a negative lookahead sets is unset once it has run.
                ("/(?:(?!(a))b)+/", "bba", vec![Some((0, 2)), None]),
                (
                    "/(?:(?!(a))(?=(b))b)+/",
                    "bb",
                    vec![Some((0, 2)), None, Some((1, 2))],
                ),
                // Repeats fancy-regex's optimiser would merge.
                (
                    "/((?:(?=(a))a)+?)*/",
                    "aa",
                    vec![Some((0, 2)), Some((1, 2)), Some((1, 2))],
                ),
                (
                    "/(?:(?=(a))a)+b?(?:(?=(a))a)+/",
                    "aa",
                    vec![Some((0, 2)), Some((0, 1)), Some((1, 2))],
                ),
                ("/(a+?)*(?!z)/", "aab", vec![Some((0, 2)), Some((1, 2))]),
            ]);
        }
        for (patterns, says) in [
            (empty, "backtracks into a longer one"),
            (reset, "leaves it unset"),
        ] {
            for pattern in patterns {
                let Err(BuildError::Dialect { hint, .. }) = js(pattern) else {
                    panic!("{pattern:?} should be refused by name");
                };
                assert!(hint.contains(says), "{pattern:?}: {hint}");
            }
        }
        for (pattern, hay, node) in read {
            let m = js(pattern).unwrap_or_else(|e| panic!("{pattern:?}: {e}"));
            let caps = m
                .captures_str(hay)
                .unwrap_or_else(|| panic!("{pattern:?} on {hay:?}"));
            let groups: Vec<_> = (0..node.len())
                .map(|i| caps.get(i).map(|g| (g.start, g.end)))
                .collect();
            assert_eq!(groups, node, "{pattern:?} on {hay:?}");
        }
        for pattern in ["/b(a){0}/", "/b(?:x(a)){0,0}/"] {
            let Err(BuildError::Dialect { hint, .. }) = js(pattern) else {
                panic!("{pattern:?} should be refused by name");
            };
            assert!(hint.contains("repeated zero times"), "{pattern:?}: {hint}");
        }
        assert!(
            js("/b(a){0,1}c{0}/").is_ok(),
            "a zero count on an atom, not a group"
        );
        let class: String = (0..10_000)
            .filter_map(|i| char::from_u32(0x4e00 + 2 * i))
            .collect();
        assert!(
            js(&format!("/[{class}]/")).is_ok(),
            "a wide class is built once"
        );
        let properties = format!("/[{}]/u", r"\p{L}".repeat(16_384));
        assert!(
            js(&properties).is_ok(),
            "a repeated property is merged, not copied"
        );
        if cfg!(any(
            feature = "backtracking",
            feature = "format-kv-patterns"
        )) {
            let many = format!("/{}{}/", "(a)".repeat(3000), r"\3000".repeat(3000));
            assert!(
                js(&many).is_ok(),
                "each backreference finds its group directly"
            );
        }
        let wide = format!("/(?:{})?/", "|".repeat(50_000));
        assert!(
            js(&wide).is_ok(),
            "an optional group of empty branches is read in one walk"
        );
    }

    /// The flags that change nothing a search for every match sees are read.
    #[test]
    fn reads_the_flags_that_leave_matching_alone() {
        for flags in ["", "g", "d", "gd", "dg"] {
            assert_eq!(spans(&format!("/a/{flags}"), "bab"), [(1, 2)]);
        }
    }

    #[test]
    fn without_the_backtracking_tier_it_names_the_tier() {
        let build = |p: &str| StrMatcher::builder().dialect(Dialect::JavaScript).build(p);
        for pattern in ["/^a/m", "/(a)\\1/", "/(?<=a)b/", "/a(?=b)/"] {
            assert!(
                matches!(build(pattern), Err(BuildError::Dialect { hint, .. }) if hint.contains("backtracking")),
                "{pattern:?}"
            );
        }
    }
}

/// The Python dialect held to `CPython`'s `re`: the rows
/// `scripts/dialect_oracle.py` writes from it for str patterns.
mod python_oracle {
    use super::engine_rows::{Outcome, check};
    use super::*;

    fn build(pattern: &str, flags: &str) -> Result<StrMatcher, BuildError> {
        let text = if flags.is_empty() {
            pattern.to_owned()
        } else {
            format!("(?{flags}){pattern}")
        };
        let builder = StrMatcher::builder().dialect(Dialect::Python);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(&text)
    }

    fn check_python(text: &str) -> Outcome {
        check(text, &build, "CPython")
    }

    /// Possessive group repeats, whose iterations `CPython` makes atomic, with
    /// the patterns scheduled dialect run 48464610648 found.
    #[test]
    fn possessive_repeats_read_as_cpython_does() {
        super::engine_rows::check_possessive(
            include_str!("../../../../../../tests/fixtures/dialect/possessive_python.jsonl"),
            &build,
            "CPython",
            &[],
        );
    }

    /// Patterns from public MIT and BSD code, each read as `CPython` reads it
    /// on every haystack or refused by name.
    #[test]
    fn the_real_pattern_corpus_reads_as_cpython_does() {
        let out = check_python(include_str!(
            "../../../../../../tests/fixtures/dialect/python.jsonl"
        ));
        eprintln!("refused:\n{}", out.refused.join("\n"));
        eprintln!(
            "rows {} read {} refused {}",
            out.rows,
            out.read,
            out.refused.len()
        );
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, CORPUS_ROWS, "rows CPython reads");
        assert_eq!(out.both_refuse, 0, "rows CPython throws on");
        assert_eq!(out.read, CORPUS_READ, "rows read");
        assert_eq!(out.refused.len(), CORPUS_ROWS - CORPUS_READ, "rows refused");
        assert_eq!(out.skipped, 0, "every span has a UTF-8 offset");
        assert_eq!(
            out.compared,
            out.read * CORPUS_HAYS,
            "each read row ran on every haystack"
        );
        super::engine_rows::assert_hints(&out, CORPUS_REFUSED);
    }

    /// Real syslog lines joined by LF and by CRLF, with blank lines and
    /// trailing blanks, read as `CPython` reads `$` with the m flag and without.
    #[test]
    fn multi_line_ends_read_as_cpython_does() {
        let out = check_python(include_str!(
            "../../../../../../tests/fixtures/dialect/python_multiline.jsonl"
        ));
        assert!(out.wrong.is_empty(), "{}", out.wrong.join("\n"));
        assert_eq!(out.rows, 14, "rows CPython reads");
        // Lookahead needs the backtracking tier, and nothing else here does.
        let read = if cfg!(any(
            feature = "backtracking",
            feature = "format-kv-patterns"
        )) {
            14
        } else {
            13
        };
        assert_eq!(out.read, read, "rows read: {:?}", out.refused);
        assert_eq!(out.skipped, 0, "every span has a UTF-8 offset");
        assert_eq!(
            out.compared,
            out.read * 10,
            "each read row ran on every haystack"
        );
    }

    /// The corpus rows.
    const CORPUS_ROWS: usize = 430;

    /// The haystacks each row runs on.
    const CORPUS_HAYS: usize = 29;

    /// The rows read, which depend on whether the backtracking tier is built.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_READ: usize = 425;
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_READ: usize = 362;

    /// What the refusals name and how many rows each refused.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("a conditional group", 2),
        ("a pattern that can match empty", 2),
        ("a backreference under the i flag", 1),
    ];
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const CORPUS_REFUSED: &[(&str, usize)] = &[
        ("a conditional group", 2),
        ("a pattern that can match empty", 2),
        ("a backreference under the i flag", 1),
        ("a backreference, \\1 or \\k<name>,", 3),
        ("a possessive quantifier", 1),
        ("a Unicode \\b or \\B", 17),
        ("lookaround, (?=...)", 42),
    ];

    /// The answers for random patterns a run of the engine wrote, when
    /// `GRIPPO_DIALECT_PYTHON_FIXTURE` names the file.
    #[test]
    fn random_patterns_read_as_cpython_does() {
        super::engine_rows::check_random("GRIPPO_DIALECT_PYTHON_FIXTURE", &build, "CPython", 30);
    }
}

/// Python read as `re` reads a str pattern: each answer is what `CPython`
/// 3.14 gave, byte offsets into the UTF-8 haystack.
mod python_dialect {
    use super::*;

    fn python(pattern: &str) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder().dialect(Dialect::Python);
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let builder = builder.backtracking(true);
        builder.build(pattern)
    }

    fn spans(pattern: &str, hay: &str) -> Vec<(usize, usize)> {
        let m = python(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
        m.find_iter(hay.as_bytes())
            .map(|g| (g.start, g.end))
            .collect()
    }

    #[test]
    fn ascii_classes_narrows_the_class_escapes_alone() {
        let ascii = |pattern: &str| {
            let builder = StrMatcher::builder().dialect(Dialect::Python);
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            let builder = builder.backtracking(true);
            builder.ascii_classes(true).build(pattern).unwrap()
        };
        for pattern in [r"\d", r"\w", r"\s", r"[\d]", r"[\w]", r"[\s]"] {
            let m = ascii(pattern);
            assert!(!m.is_match("\u{663}\u{e9}\u{a0}".as_bytes()), "{pattern}");
        }
        assert!(ascii(r"(?i)k").is_match("\u{212a}".as_bytes()));
        // A `\b` stays Unicode, which only the backtracking tier reads.
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        assert!(!ascii(r"a\b").is_match("a\u{e9}".as_bytes()));
    }

    #[test]
    fn reads_python_syntax() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (
                "(?P<y>\\d{4})-(?P<m>\\d\\d)",
                "on 2026-12 \u{663}\u{664}",
                &[(3, 10)],
            ),
            (
                "\\w+",
                "caf\u{e9} \u{2460} x\u{301} _a",
                &[(0, 5), (6, 9), (10, 11), (14, 16)],
            ),
            ("\\d+", "a1\u{663} 22\u{b2}", &[(1, 4), (5, 7)]),
            ("\\s+", "a\u{a0} \u{1c}\u{85}b", &[(1, 7)]),
            ("(?a)\\w+", "caf\u{e9} x", &[(0, 3), (6, 7)]),
            ("(?a)\\d", "1\u{663}", &[(0, 1)]),
            ("(?a)\\s", "\u{a0} ", &[(2, 3)]),
            ("(?i)k", "K\u{212a}k", &[(0, 1), (1, 4), (4, 5)]),
            ("(?i)s", "S\u{17f}s", &[(0, 1), (1, 3), (3, 4)]),
            (
                "(?i)i",
                "I\u{131}\u{130}i",
                &[(0, 1), (1, 3), (3, 5), (5, 6)],
            ),
            ("(?a)(?i)k", "K\u{212a}k", &[(0, 1), (4, 5)]),
            ("(?i:a)b", "Ab AB", &[(0, 2)]),
            ("a(?i:b)c", "aBc aBC", &[(0, 3)]),
            ("(?s)a.b", "a\nb", &[(0, 3)]),
            ("a.b", "a\nb a\rb", &[(4, 7)]),
            ("^b$", "a\nb\nc", &[]),
            ("a$", "a\n", &[(0, 1)]),
            ("a$", "a\n\n", &[]),
            ("a\\Z", "a\n", &[]),
            ("a\\Z", "a", &[(0, 1)]),
            ("a\\z", "a", &[(0, 1)]),
            ("\\Aa", "aa\na", &[(0, 1)]),
            ("(?m)\\Aa", "a\na", &[(0, 1)]),
            ("x*", "axx", &[(0, 0), (1, 3), (3, 3)]),
            ("a{,2}", "aaa", &[(0, 2), (2, 3), (3, 3)]),
            ("(?x) a b # c", "abc", &[(0, 2)]),
            ("[\\w.-]+", "a.b-c d", &[(0, 5), (6, 7)]),
            ("\\x41\u{e9}\\101", "A\u{e9}A", &[(0, 4)]),
            (
                "(?a)\\bfoo\\b",
                "foo \u{e9}foo foo_ foo",
                &[(0, 3), (6, 9), (15, 18)],
            ),
            ("(?#c)a", "a", &[(0, 1)]),
            ("(?#a\\)b(?#c)d", "bd", &[(1, 2)]),
            ("(?#a\\\\)d", "bd", &[(1, 2)]),
            ("(?x)#x\\\nb\nd", "bd", &[(1, 2)]),
            ("(?x) (?i)d", "bD", &[(1, 2)]),
            ("(?u)(?i)d", "bD", &[(1, 2)]),
            ("\\.\\*", "a.*", &[(1, 3)]),
            ("(?:ab)+", "ababa", &[(0, 4)]),
            ("(a|ab)(c|bcd)(d*)", "abcd", &[(0, 4)]),
            ("(?a)(?i)[k]+", "kKK", &[(0, 3)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// The constructs only the backtracking tier reads.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn reads_python_syntax_on_the_backtracking_tier() {
        let rows: &[(&str, &str, &[(usize, usize)])] = &[
            (
                "(?P<q>['\\\"]).*?(?P=q)",
                "say 'hi' and \"yo\" 'x",
                &[(4, 8), (13, 17)],
            ),
            ("(?m)^b$", "a\nb\nc", &[(2, 3)]),
            ("(?m)^( *)(.*)$", "a\n  b", &[(0, 1), (2, 5)]),
            ("(?m)[ \\t]+$", "a  \nb \t", &[(1, 3), (5, 7)]),
            ("(?a)(?m)x$", "x\ny\nx", &[(0, 1), (4, 5)]),
            ("\\bfoo\\b", "foo \u{e9}foo foo_ foo", &[(0, 3), (15, 18)]),
            ("\\Bo", "foo oo", &[(1, 2), (2, 3), (5, 6)]),
            ("(a)\\1", "aa a", &[(0, 2)]),
            ("(?<=\\$)\\d+", "$12 34", &[(1, 3)]),
            ("(?<=\\S)x", "x ax", &[(3, 4)]),
            ("(?<!a)b", "ab cb", &[(4, 5)]),
            ("(?<=(a))b", "ab cb", &[(1, 2)]),
            ("(?<=(?P<x>a))b", "ab cb", &[(1, 2)]),
            ("(?<!is\\s)x", "is x ax", &[(6, 7)]),
            ("(?<!\\\\)\"", "a\\\" b\"", &[(5, 6)]),
            ("a(?=b)", "ab a", &[(0, 1)]),
            ("a++b", "aab", &[(0, 3)]),
            ("(?>a+)b", "aaab", &[(0, 4)]),
            // Each iteration of a possessive repeat is atomic in CPython.
            ("(?:aa|a){2}+b", "aab", &[]),
            ("(?>(?:aa|a){2})b", "aab", &[(0, 3)]),
            ("(?:aa|a){1,2}+b", "aab", &[(0, 3)]),
            ("(?:aa|a)(?#c){2}+b", "aab", &[]),
            ("(?x)(?:aa|a) {2}+b", "aab", &[]),
            ("(?:x)a{2}+a", "xaaa", &[(0, 4)]),
            // The repeat's atomic groups move the lookahead the lookbehind holds.
            ("(?<=(?:(?=a)a){2}+)b", "aab", &[(2, 3)]),
        ];
        for (pattern, hay, want) in rows {
            assert_eq!(&spans(pattern, hay), want, "{pattern:?} on {hay:?}");
        }
    }

    /// What `CPython` throws on is refused by name, as is what it reads and
    /// this reading doesn't.
    #[test]
    fn refuses_what_it_cant_read() {
        for pattern in [
            "a{2}{3}",
            "(?<=a+)b",
            "(?<=a|bc)x",
            "a(?i)b",
            "(?-i)a",
            "(?au)a",
            "(?a)(?u)a",
            "(?u)(?a)a",
            "(?i-:a)",
            "(?s)(?:)(?i)a",
            "(?s) (?i)a",
            "(?s)|(?i)a",
            "(?#a\\)b",
            "(?x)a#b\\",
            "(?L)a",
            "(?P<n>a)(?P<n>b)",
            "(?P=x)",
            "(?P<1>a)",
            "[z-a]",
            "[\\d-z]",
            "(a",
            "a)",
            "a**",
            "\\8",
            "(a)\\2",
            "a{2,1}",
            "(?(1)a|b)",
            "(a)(?(1)b|c)",
            "(?a:\\w)",
            "(?i)(a)\\1",
            "\\p{L}",
            "\\X",
            "\\G",
            "\\R",
            "(?|a|b)",
            "(?<n>a)",
            "a*?",
            "(?=a)|b",
        ] {
            assert!(
                matches!(python(pattern), Err(BuildError::Dialect { .. })),
                "{pattern:?} should be refused by name"
            );
        }
        for (pattern, hint) in [
            ("(?<=a+)b", "one width"),
            ("a(?i)b", "middle of the pattern"),
            ("(?(1)a|b)", "conditional"),
            ("(?a:\\w)", "scoped"),
            ("(?L)a", "L flag"),
            ("a*?", "can match empty"),
        ] {
            let Err(BuildError::Dialect { hint: got, .. }) = python(pattern) else {
                panic!("{pattern:?} should be refused by name");
            };
            assert!(got.contains(hint), "{pattern:?}: {got}");
        }
    }

    #[test]
    fn leading_flag_groups_stack() {
        assert_eq!(spans("(?a)(?i)(?m)k", "Kk"), vec![(0, 1), (1, 2)]);
        assert!(python("(?i)a(?m)b").is_err());
    }

    #[test]
    fn without_the_backtracking_tier_it_names_the_tier() {
        let build = |p: &str| StrMatcher::builder().dialect(Dialect::Python).build(p);
        for pattern in ["a++", "(?>a)", "(?<=a)b", "(a)\\1", "\\bfoo", "a(?=b)"] {
            assert!(
                matches!(build(pattern), Err(BuildError::Dialect { hint, .. }) if hint.contains("backtracking")),
                "{pattern:?}"
            );
        }
        assert!(build("(?a)\\bfoo\\b").is_ok());
        assert_eq!(build("(?m)a$").map(|m| m.tier()).ok(), Some(Tier::Regex));
    }
}

/// Java's `$` searched on the haystack cut before its final terminator, or
/// first with each `$` read as `Look::EndLF`, held to the marked search either
/// replaces: each matcher is built a second time with it turned off.
mod line_end_cut {
    use super::*;
    use crate::sub::strmatch::strmatch::chain::Chain;
    use crate::sub::strmatch::strmatch::classify::WHOLE_OFF;
    use crate::sub::strmatch::strmatch::dialect::Terminators;
    use crate::sub::strmatch::strmatch::plan::{EndRule, JavaEnd, Plan, ShapeOp};

    /// Each haystack is tried ending in each of these.
    const ENDINGS: [&str; 8] = [
        "\n", "\r\n", "\r", "\u{85}", "\u{2028}", "\u{2029}", "\n\r", "",
    ];

    /// The rule of each kind of final terminator, as a letter: whole, cut,
    /// ordered or marked.
    fn rules(m: &StrMatcher) -> String {
        let Plan::LineEnd(le) = &m.plan else {
            return "WWWWWW".to_owned();
        };
        le.rules()
            .iter()
            .map(|rule| match rule {
                EndRule::Whole => 'W',
                EndRule::Cut => 'C',
                EndRule::Ordered { .. } => 'O',
                EndRule::Marked | EndRule::PerKind => 'M',
            })
            .collect()
    }

    /// Whether every kind of final terminator is cut.
    fn cuts(m: &StrMatcher) -> bool {
        rules(m) == "CCCCCC"
    }

    fn orders(m: &StrMatcher) -> bool {
        rules(m).contains('O')
    }

    /// Whether `m` answers a final terminator through the literals that end
    /// every match, which no rule changes.
    fn ends_in_literals(m: &StrMatcher) -> bool {
        matches!(&m.plan, Plan::LineEnd(le) if matches!(le.java, JavaEnd::Literals { .. }))
    }

    /// `m` with its cut, whole and ordered rules turned off and any end run
    /// replaced by its regex, so a haystack that ends in a terminator runs the
    /// marked search.
    fn unruled(mut m: StrMatcher) -> StrMatcher {
        if let Plan::LineEnd(le) = &mut m.plan {
            le.rule = EndRule::Marked;
            le.per_kind = None;
        }
        by_regex(m)
    }

    /// `pattern` built with whole ends turned off: a [`Plan::LineEnd`] with
    /// its marked search wherever the pattern has a `$`.
    fn marked(builder: &StrMatcherBuilder, pattern: &str) -> Result<StrMatcher, BuildError> {
        WHOLE_OFF.with(|off| off.set(true));
        let built = builder.build(pattern);
        WHOLE_OFF.with(|off| off.set(false));
        built
    }

    /// Whether `m` reads each `$` as the end, where `marked` keeps the marked
    /// search.
    fn wholes(m: &StrMatcher, marked: &StrMatcher) -> bool {
        !matches!(m.plan, Plan::LineEnd(_)) && matches!(marked.plan, Plan::LineEnd(_))
    }

    fn has_eol(m: &StrMatcher) -> bool {
        matches!(&m.plan, Plan::LineEnd(le) if matches!(&le.java, JavaEnd::Regex { eol: Some(_), .. }))
    }

    /// `m` with its `eol` search dropped, so a haystack that ends in a
    /// terminator runs the marked search alone.
    fn no_eol(mut m: StrMatcher) -> StrMatcher {
        if let Plan::LineEnd(le) = &mut m.plan
            && let JavaEnd::Regex { eol, .. } = &mut le.java
        {
            *eol = None;
        }
        m
    }

    fn spans(found: impl Iterator<Item = Match>) -> Vec<(usize, usize)> {
        found.map(|g| (g.start, g.end)).collect()
    }

    /// `find`, `find_from` at every offset, `find_iter`, `split` and the
    /// count agree on `m` and `reference`.
    fn assert_same(m: &StrMatcher, reference: &StrMatcher, hay: &[u8], label: &str) {
        let first = |x: &StrMatcher| x.find(hay).map(|g| (g.start, g.end));
        assert_eq!(first(m), first(reference), "find {label}");
        assert_eq!(m.is_match(hay), reference.is_match(hay), "is_match {label}");
        for from in 0..=hay.len() + 1 {
            let at = |x: &StrMatcher| {
                x.try_find_from(hay, from)
                    .unwrap()
                    .map(|g| (g.start, g.end))
            };
            assert_eq!(at(m), at(reference), "find_from {from} {label}");
        }
        assert_eq!(
            spans(m.find_iter(hay)),
            spans(reference.find_iter(hay)),
            "find_iter {label}"
        );
        let pieces = |x: &StrMatcher| x.split(hay).collect::<Vec<&[u8]>>();
        assert_eq!(pieces(m), pieces(reference), "split {label}");
        assert_eq!(
            m.find_iter(hay).count(),
            reference.find_iter(hay).count(),
            "count {label}"
        );
    }

    /// `hay` without a final terminator, then with each of [`ENDINGS`].
    fn endings(hay: &str) -> impl Iterator<Item = String> + '_ {
        let base = ENDINGS
            .iter()
            .filter(|e| !e.is_empty())
            .find_map(|e| hay.strip_suffix(e))
            .unwrap_or(hay);
        ENDINGS.iter().map(move |e| format!("{base}{e}"))
    }

    /// A dialect's reference fixture: each pattern written with no flags, and
    /// the haystacks it runs on.
    pub(super) fn fixture(text: &str) -> (Vec<String>, Vec<String>) {
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let (meta, rows) = rows.split_last().unwrap();
        let hays = meta["hays"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_owned())
            .collect();
        let patterns = rows
            .iter()
            .filter(|r| r["flags"].as_str().unwrap_or_default().is_empty())
            .map(|r| r["pattern"].as_str().unwrap().to_owned())
            .collect();
        (patterns, hays)
    }

    /// Real log lines of at most 96 bytes from every committed source: one
    /// ASCII line in 500 and one other line in 20, 16 lines in all.
    pub(super) fn corpus_lines() -> Vec<String> {
        use std::collections::BTreeSet;

        use crate::sub::strmatch::shared_tests::corpus::{
            MANIFEST, Unit, for_each_record_of, lines,
        };

        let tags: BTreeSet<&str> = MANIFEST
            .iter()
            .flat_map(|s| &s.files)
            .flat_map(|f| f.tags.iter().map(String::as_str))
            .collect();
        let tags: Vec<&str> = tags.into_iter().collect();
        let (mut out, mut seen) = (Vec::new(), 0_usize);
        for_each_record_of(&tags, |r| {
            let each: Vec<&[u8]> = match r.unit {
                Unit::Line => vec![r.bytes],
                Unit::File => lines(r.bytes).map(|(_, l)| l).collect(),
            };
            for bytes in each {
                seen += 1;
                let Ok(line) = std::str::from_utf8(bytes) else {
                    continue;
                };
                let every = if line.is_ascii() { 500 } else { 20 };
                if out.len() < 16 && line.len() <= 96 && seen % every == 0 {
                    out.push(line.to_owned());
                }
            }
        });
        assert_eq!(out.len(), 16, "corpus lines");
        out
    }

    /// The dialects whose fixtures read `$` before a final terminator.
    pub(super) fn dialects() -> [(Dialect, &'static str); 3] {
        [
            (
                Dialect::Java,
                include_str!("../../../../../../tests/fixtures/dialect/java.jsonl"),
            ),
            (
                Dialect::Pcre,
                include_str!("../../../../../../tests/fixtures/dialect/pcre2.jsonl"),
            ),
            (
                Dialect::Python,
                include_str!("../../../../../../tests/fixtures/dialect/python.jsonl"),
            ),
        ]
    }

    /// Every fixture pattern a dialect builds with a cut or an `eol` search,
    /// on the fixture's haystacks, real log lines and the same lines joined
    /// three to a haystack, each ending in every terminator and in none, finds
    /// what the marked search finds. Java's terminators never get `eol`.
    #[test]
    fn the_cut_and_eol_find_what_the_marked_search_finds_over_the_corpus() {
        let lines = corpus_lines();
        let joined: Vec<String> = lines.chunks(3).map(|three| three.join("\n")).collect();
        let (mut cut, mut whole, mut ordered, mut eol, mut kept, mut compared) =
            (0_usize, 0, 0, 0, 0, 0_usize);
        for (dialect, text) in dialects() {
            let (patterns, hays) = fixture(text);
            let builder = StrMatcher::builder().dialect(dialect);
            for pattern in &patterns {
                let Ok(m) = builder.build(pattern) else {
                    continue;
                };
                let line_end = marked(&builder, pattern).unwrap();
                if !matches!(line_end.plan, Plan::LineEnd(_)) {
                    continue;
                }
                assert!(dialect != Dialect::Java || !has_eol(&m), "{pattern:?}");
                let reference = if wholes(&m, &line_end) {
                    whole += 1;
                    by_regex(line_end)
                } else if rules(&m) != "MMMMMM" {
                    cut += usize::from(rules(&m).contains('C'));
                    ordered += usize::from(orders(&m));
                    unruled(builder.build(pattern).unwrap())
                } else if has_eol(&m) {
                    eol += 1;
                    by_regex(no_eol(builder.build(pattern).unwrap()))
                } else {
                    kept += 1;
                    continue;
                };
                for hay in hays.iter().chain(&lines).chain(&joined) {
                    for hay in endings(hay) {
                        let label = format!("{dialect:?} {pattern:?} on {hay:?}");
                        assert_same(&m, &reference, hay.as_bytes(), &label);
                        compared += 1;
                    }
                }
            }
        }
        println!(
            "cut {cut} patterns, whole {whole}, ordered {ordered}, eol on {eol}, kept the marked search on {kept}, {compared} haystacks"
        );
        assert!(cut >= 100, "{cut} patterns cut");
        assert!(whole >= 5, "{whole} patterns whole");
        assert!(eol >= 15, "{eol} patterns with eol");
        assert!(kept >= 10, "{kept} patterns kept");
    }

    /// Each `$` reached after a greedy, unbounded repeat of a class holding
    /// every terminator stops, through groups, branches and skippable
    /// repeats: the last field, path segment, value or list item of a line.
    const WHOLE: [&str; 16] = [
        r"[^ ]+$",
        r"[^,]*$",
        r#"[^"]+$"#,
        r"[^=]+$",
        r"([^/]*)$",
        r"\D+$",
        r"\W*$",
        r"(?s).*$",
        r"(?s)(.+)$",
        r"(?:x[^ ]+|[^,]*)$",
        r"([^=]+)=([^;]+)(;|$)",
        r"^[^,]+(?:,[^,]+)*$",
        r"^[^:]+(?:::(?:[^:]+))?$",
        r"[^ ]+($)",
        r"a?[^ ]+(?:=[^=]*)?$",
        r"[^ ]+(?:,|$|[^k]*$)",
    ];

    /// Near misses that keep the marked search: a look between, a branch
    /// without the repeat, a class missing a terminator, and text after `$`,
    /// which the dialect refuses or hands to the backtracking tier.
    const NOT_WHOLE: [&str; 4] = [r"[^ ]+\b$", r"(?:foo|[^ ]+)$", r"[^ \n]+$", r"[^ ]*$\r\n"];

    /// In every dialect, each [`WHOLE`] pattern is built whole and finds what
    /// the marked search finds on real log lines, alone and joined three to a
    /// haystack, ending in every terminator, in none and in two `\n`. Each
    /// [`NOT_WHOLE`] pattern isn't whole.
    #[test]
    fn a_whole_end_finds_what_the_marked_search_finds() {
        let lines = corpus_lines();
        let joined: Vec<String> = lines.chunks(3).map(|three| three.join("\n")).collect();
        let mut near = 0_usize;
        for (dialect, _) in dialects() {
            let builder = StrMatcher::builder().dialect(dialect);
            for pattern in WHOLE {
                let m = builder.build(pattern).unwrap();
                let reference = marked(&builder, pattern).unwrap();
                assert!(wholes(&m, &reference), "{dialect:?} {pattern:?} is whole");
                for hay in lines.iter().chain(&joined) {
                    for hay in endings(hay).chain([format!("{hay}\n\n")]) {
                        let label = format!("{dialect:?} {pattern:?} on {hay:?}");
                        assert_same(&m, &reference, hay.as_bytes(), &label);
                    }
                }
            }
            for pattern in NOT_WHOLE {
                // A dialect may refuse one, which builds no plan at all.
                let Ok(m) = builder.build(pattern) else {
                    continue;
                };
                let line_end = marked(&builder, pattern).unwrap();
                assert!(
                    !wholes(&m, &line_end),
                    "{dialect:?} {pattern:?} isn't whole"
                );
                near += 1;
            }
        }
        assert!(near >= 7, "{near} near misses built");
    }

    /// Java patterns and the rule each kind of final terminator gets, in the
    /// order `\n`, `\r`, `\r\n`, U+0085, U+2028, U+2029: whole, cut, ordered
    /// or marked. ASCII `\s` holds `\n` and `\r` and `\S` the rest, so a class
    /// reads some kinds and misses others, and `\r\n` with one of its two
    /// characters held takes no rule but ordered or marked.
    const PER_KIND: [(&str, &str); 11] = [
        (r"\w+=\S+$", "CCCWWW"),
        (r"[^\r\n]+$", "CCCWWW"),
        (r"[^\n]+$", "CWOWWW"),
        (r"[^\r]+$", "WCOWWW"),
        (r"\s+$", "WWWCCC"),
        (r"\s*$", "WWWMMM"),
        (r"\w+$", "CCCCCC"),
        (r"[^ ]+?$", "OOOOOO"),
        (r"[^\r]+?$", "OCOOOO"),
        (
            r"(?i)^\s*(==|!=|[<>]=?|after|since|before|until)?\s*(.+?)\s*$",
            "WWWCCC",
        ),
        (r"(?:[^,\n]+,)?\S+$", "CMMWWW"),
    ];

    /// Each [`PER_KIND`] pattern gets the rules it lists and finds what the
    /// marked search finds on real log lines, alone and joined three to a
    /// haystack, ending in every terminator, in none and in two `\n`.
    #[test]
    fn java_reads_each_kind_of_terminator_by_its_own_rule() {
        let lines = corpus_lines();
        let joined: Vec<String> = lines.chunks(3).map(|three| three.join("\n")).collect();
        for java_empty in [false, true] {
            let builder = StrMatcher::builder()
                .dialect(Dialect::Java)
                .java_empty_matches(java_empty);
            for (pattern, want) in PER_KIND {
                let m = builder.build(pattern).unwrap();
                assert_eq!(rules(&m), want, "{pattern:?}");
                let reference = unruled(marked(&builder, pattern).unwrap());
                for hay in lines.iter().chain(&joined) {
                    for hay in endings(hay).chain([format!("{hay}\n\n")]) {
                        let label = format!("{pattern:?} java_empty={java_empty} on {hay:?}");
                        assert_same(&m, &reference, hay.as_bytes(), &label);
                    }
                }
            }
        }
    }

    /// The kind index of a haystack's final terminator is the one `ENDINGS`
    /// lists it at: `\n`, `\r\n`, `\r`, U+0085, U+2028, U+2029, and `\r` for a
    /// `\n\r` ending.
    #[test]
    fn the_kind_index_names_the_final_terminator() {
        let kinds = [0, 2, 1, 3, 4, 5, 1];
        for (ending, kind) in ENDINGS.iter().zip(kinds) {
            let hay = format!("ab{ending}");
            let t = Terminators::Java.final_in(hay.as_bytes()).unwrap();
            assert_eq!(
                Terminators::Java.kind(hay.as_bytes(), t),
                kind,
                "{ending:?}"
            );
        }
        assert_eq!(Terminators::Java.final_in(b"ab"), None);
        assert_eq!(Terminators::Lf.kind(b"ab\n", 2), 0);
    }

    /// d27, d37 and d47 of the d-set on its 27 real haystacks, each also
    /// ending in every terminator, find what the marked search finds in the
    /// dialects that read a `$` before one.
    #[test]
    fn the_d_set_finds_what_the_marked_search_finds() {
        fn load(bytes: &[u8]) -> Vec<String> {
            let (mut out, mut at) = (Vec::new(), 0);
            while at < bytes.len() {
                let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
                out.push(String::from_utf8(bytes[at + 4..at + 4 + len].to_vec()).unwrap());
                at += 4 + len;
            }
            out
        }
        let pats = load(include_bytes!(
            "../../../../examples/line-end-data/d-pats.bin"
        ));
        let hays = load(include_bytes!(
            "../../../../examples/line-end-data/d-hays.bin"
        ));
        assert_eq!(hays.len(), 27);
        for dialect in [Dialect::Java, Dialect::Pcre] {
            let builder = StrMatcher::builder().dialect(dialect);
            for at in [27, 37, 47] {
                let pattern = &pats[at];
                let m = builder.build(pattern).unwrap();
                let reference = unruled(marked(&builder, pattern).unwrap());
                for hay in &hays {
                    for hay in endings(hay) {
                        let label = format!("d{at} {dialect:?} on {hay:?}");
                        assert_same(&m, &reference, hay.as_bytes(), &label);
                    }
                }
            }
        }
    }

    /// A class loop after a prefix of one length that takes no terminator:
    /// lazy, bounded, a single class or a short key before it.
    const ORDERED: [&str; 10] = [
        r"[^ ]+?$",
        r"[^ ]{2,}?$",
        r"[^ ]{1,5}$",
        r"[^ ]{2,4}$",
        r"\s$",
        r"[^a]$",
        r"k=[^ ]+?$",
        r"k=[^ ]*?$",
        r"[0-9]\s$",
        r"[ab]k[^ ]{1,2}?$",
    ];

    /// Near misses that keep the marked search: a prefix of more than one
    /// length, and a branch before `$`.
    const NOT_ORDERED: [&str; 3] = [r"a*[^ ]+?$", r"\w+=[^ ]+?$", r"(?:k|[^ ]+)$"];

    /// In every dialect, each [`ORDERED`] pattern is built ordered, or ends
    /// in literals as Java's six-character `\s` does, and finds
    /// what the marked search finds on real log lines, alone and joined three
    /// to a haystack, ending in every terminator, in none and in two `\n`.
    /// Each [`NOT_ORDERED`] pattern keeps the marked search, and
    /// `a*[^ ]+?$` on `aaa\n` takes the `\n`.
    #[test]
    fn an_ordered_end_finds_what_the_marked_search_finds() {
        let lines = corpus_lines();
        let joined: Vec<String> = lines.chunks(3).map(|three| three.join("\n")).collect();
        for (dialect, _) in dialects() {
            let builder = StrMatcher::builder().dialect(dialect);
            for pattern in ORDERED {
                let m = builder.build(pattern).unwrap();
                assert!(
                    orders(&m) || ends_in_literals(&m),
                    "{dialect:?} {pattern:?} is ordered"
                );
                let reference = unruled(builder.build(pattern).unwrap());
                for hay in lines.iter().chain(&joined) {
                    for hay in endings(hay).chain([format!("{hay}\n\n")]) {
                        let label = format!("{dialect:?} {pattern:?} on {hay:?}");
                        assert_same(&m, &reference, hay.as_bytes(), &label);
                    }
                }
            }
            for pattern in NOT_ORDERED {
                let m = builder.build(pattern).unwrap();
                assert!(!orders(&m), "{dialect:?} {pattern:?} isn't ordered");
            }
            let m = builder.build(r"a*[^ ]+?$").unwrap();
            assert_eq!(
                m.find(b"aaa\n").map(|g| (g.start, g.end)),
                Some((0, 4)),
                "{dialect:?}"
            );
        }
    }

    /// The lazy bench row's pattern on the firewall line with its `\n` finds
    /// the two spans the marked search finds: the last field, then the `\n`.
    #[test]
    fn the_lazy_last_field_finds_two_spans() {
        let line = "date=2024-01-01 action=deny src=10.0.0.1 dst=10.0.0.2\n";
        let m = StrMatcher::builder()
            .dialect(Dialect::Pcre)
            .build(r"[^ ]+?$")
            .unwrap();
        let t = line.len() - 1;
        let start = line.rfind(' ').unwrap() + 1;
        assert_eq!(
            spans(m.find_iter(line.as_bytes())),
            [(start, t), (t, t + 1)]
        );
        let reference = unruled(
            StrMatcher::builder()
                .dialect(Dialect::Pcre)
                .build(r"[^ ]+?$")
                .unwrap(),
        );
        assert_eq!(
            spans(m.find_iter(line.as_bytes())),
            spans(reference.find_iter(line.as_bytes()))
        );
    }

    #[test]
    fn the_cut_takes_only_what_cannot_reach_the_terminator() {
        let java = StrMatcher::builder().java_line_end(true);
        let pcre = StrMatcher::builder().dialect(Dialect::Pcre);
        // (builder, pattern, whether it cuts)
        let rows: &[(&StrMatcherBuilder, &str, bool)] = &[
            (&java, r"\n$", false),
            (&java, r"[^ ]+$", false),
            (&java, r"[^ ]+?$", false),
            (&java, "$", false),
            (&java, r"\d*$", false),
            (&java, "a|b$", true),
            (&java, r"\w+\z|x$", false),
            (&java, r"\w+\b$", true),
            (&java, r"(?-u:[\x80-\xFF])+$", false),
            (&java, r"(?-u:[a-z])+$", true),
            (&java, r"x\x{85}y$", false),
            (&java, r"[^\n]+$", false),
            (&java, r"\d+$", true),
            (&pcre, r"[^\n]+$", true),
            (&pcre, r"\w+$", true),
        ];
        let hays = [
            "ab 12",
            "a",
            "",
            "b",
            "x\u{85}y",
            "ab\r",
            "\u{e9}t\u{e9}",
            "a b\u{2028}c",
            "1 22",
        ];
        for (builder, pattern, want) in rows {
            let m = builder.build(pattern).unwrap();
            assert_eq!(cuts(&m), *want, "{pattern:?}");
            let reference = unruled(builder.build(pattern).unwrap());
            for hay in hays {
                for hay in endings(hay) {
                    let label = format!("{pattern:?} on {hay:?}");
                    assert_same(&m, &reference, hay.as_bytes(), &label);
                }
            }
        }
    }

    /// `split` and `split_str` give the pieces and count `splitn` and
    /// `splitn_str` give with no limit, for every fixture pattern under its
    /// dialect and under none, on the fixture's haystacks and real log lines.
    #[test]
    fn split_agrees_with_splitn_unlimited_over_the_corpus() {
        let lines = corpus_lines();
        let mut checked = 0_usize;
        for (dialect, text) in dialects() {
            let (patterns, hays) = fixture(text);
            for pattern in &patterns {
                for builder in [
                    StrMatcher::builder().dialect(dialect),
                    StrMatcher::builder(),
                ] {
                    let Ok(m) = builder.build(pattern) else {
                        continue;
                    };
                    for hay in hays.iter().chain(&lines) {
                        let label = format!("{dialect:?} {pattern:?} on {hay:?}");
                        let split: Vec<&[u8]> = m.split(hay.as_bytes()).collect();
                        let splitn: Vec<&[u8]> = m.splitn(hay.as_bytes(), usize::MAX).collect();
                        assert_eq!(split, splitn, "split {label}");
                        assert_eq!(
                            m.split(hay.as_bytes()).count(),
                            split.len(),
                            "count {label}"
                        );
                        let split: Vec<&str> = m.split_str(hay).collect();
                        let splitn: Vec<&str> = m.splitn_str(hay, usize::MAX).collect();
                        assert_eq!(split, splitn, "split_str {label}");
                        assert_eq!(m.split_str(hay).count(), split.len(), "count_str {label}");
                        checked += 1;
                    }
                }
            }
        }
        println!("split: {checked} pattern and haystack pairs");
        assert!(checked >= 20_000, "{checked} pairs");
    }

    /// Chains of class runs that end the haystack, each inside its last class.
    const RUNS: [&str; 26] = [
        r"[^ ]+$",
        r"[^ ]+?$",
        r"[^ \n]+$",
        r"[^\n]+$",
        r"\w+=\S+$",
        r"\w+=\S+?$",
        r"key=\S+$",
        r"\d+:\S+$",
        r"\d+$",
        r"\d{2,}$",
        r"a\w+$",
        r"\w{3}=\S+$",
        r"\S\S+$",
        r"(\S+)$",
        r"(\w+)=(\S+)$",
        r"[a-z]+$",
        r"\w+$",
        r"x+$",
        r"[a-f0-9]{2}:[a-f0-9:]+$",
        // A last class that takes the terminator, greedy and lazy: a start has
        // two ends, at the haystack's end and before its final terminator.
        r"\w+=[^ ]+$",
        r"\w+=[^ ]+?$",
        r"[^\n]+?$",
        r"\s+$",
        r"\s+?$",
        r"[ \n]+$",
        r"[ \n]+?$",
    ];

    /// How each dialect reads `$`.
    fn run_builders() -> [(&'static str, StrMatcherBuilder); 6] {
        [
            ("plain", StrMatcher::builder()),
            ("java_line_end", StrMatcher::builder().java_line_end(true)),
            (
                "ascii",
                StrMatcher::builder()
                    .java_line_end(true)
                    .ascii_classes(true),
            ),
            ("pcre", StrMatcher::builder().dialect(Dialect::Pcre)),
            ("java", StrMatcher::builder().dialect(Dialect::Java)),
            ("python", StrMatcher::builder().dialect(Dialect::Python)),
        ]
    }

    /// The plan `m` searches with, under any line-end wrapper.
    fn core(m: &mut StrMatcher) -> &mut Plan {
        match &mut m.plan {
            Plan::LineEnd(le) => &mut le.inner,
            plan => plan,
        }
    }

    fn has_run(m: &mut StrMatcher) -> bool {
        matches!(core(m), Plan::Shape(ShapeOp::Chain(chain)) if chain.has_tail())
    }

    /// `m` with its end run, when it has one, replaced by what `f` makes of it.
    fn rework(mut m: StrMatcher, f: impl FnOnce(Chain) -> Plan) -> StrMatcher {
        let slot = core(&mut m);
        *slot = match std::mem::replace(slot, Plan::Shape(ShapeOp::ContainsByte(0))) {
            Plan::Shape(ShapeOp::Chain(run)) => f(*run),
            other => other,
        };
        m
    }

    /// `m` searched by the regex behind its end run.
    fn by_regex(m: StrMatcher) -> StrMatcher {
        rework(m, |run| Plan::Meta(Box::new(run.own_regex())))
    }

    /// `m` with an end run whose regex finds nothing.
    fn run_alone(m: StrMatcher) -> StrMatcher {
        rework(m, |run| {
            Plan::Shape(ShapeOp::Chain(Box::new(run.with_failing_fallback())))
        })
    }

    /// [`assert_same`], and `is_match` and `find_within` agree too.
    fn assert_run_same(m: &StrMatcher, reference: &StrMatcher, hay: &[u8], label: &str) {
        assert_same(m, reference, hay, label);
        assert_eq!(m.is_match(hay), reference.is_match(hay), "is_match {label}");
        for to in 0..=hay.len() {
            let within = |x: &StrMatcher| x.find_within(hay, 0, to).map(|g| (g.start, g.end));
            assert_eq!(within(m), within(reference), "find_within 0..{to} {label}");
        }
    }

    /// Haystacks that end a chain at its edges: runs, the lead's byte, empty
    /// and short ones, characters past ASCII at each end.
    const RUN_HAYS: [&str; 33] = [
        "",
        "a",
        " ",
        "=",
        "a=",
        "=a",
        "a=b",
        "a=b c",
        "x a=b",
        "a=b a=b",
        "a==b",
        "k=v=w",
        "key=value",
        "ab cd=ef",
        "1:2",
        "12:3 4:5",
        " a=b ",
        "a  b",
        "\u{e9}=x",
        "x=\u{e9}",
        "\u{e9}",
        "a \u{e9}b=c",
        "3f-a9",
        "line one\nk=v",
        "k=v\nk=w",
        "k=v\r\nk=w",
        "xx yy",
        "\n",
        " \n",
        "a\n\n",
        "k=\n",
        "k=v \n",
        "a \n b",
    ];

    /// Bytes that aren't UTF-8, inside and at the end of a run.
    const RUN_BYTES: [&[u8]; 9] = [
        b"a=b\xFF",
        b"\xFFa=b",
        b"a=\xFFb",
        b"x \xC3",
        b"k=v\xC3\xA9\xFF",
        b"\x85",
        b"a=b\xE2\x80",
        b"a \xC3\xA9=b\xF0\x9F",
        b"\xFF",
    ];

    fn ending_bytes(base: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
        ENDINGS.iter().map(move |e| [base, e.as_bytes()].concat())
    }

    #[test]
    fn a_chain_of_class_runs_that_ends_the_haystack_is_an_end_run() {
        for pattern in RUNS {
            let m = StrMatcher::new(pattern).unwrap();
            assert_eq!(
                (m.tier(), m.reason()),
                (Tier::Byte, "byte:end-run"),
                "{pattern:?}"
            );
        }
        let not = [
            r"\w+\S+$",
            r"\d+\S+$",
            r"a*\S+$",
            r"\S{1,5}$",
            r"\S*$",
            r"\S+\b$",
            r"\w{1,3}=\S+$",
            r"\w+=\w+=\S+$",
            r"(?m)\S+$",
            r"^\S+$",
            r"\S+$|x",
            r"[a-z]\d+$",
            r"\w+=\u{e9}+$",
            r"\w+=\S$",
            r"\S+",
        ];
        for pattern in not {
            let m = StrMatcher::new(pattern).unwrap();
            assert_ne!(m.reason(), "byte:end-run", "{pattern:?}");
        }
        let folded = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build(r"\w+=\S+$")
            .unwrap();
        assert_eq!(folded.reason(), "byte:end-run");
    }

    /// Each chain, under every reading of `$`, on real log lines, the fixtures'
    /// haystacks and edge ones, each ending in every terminator, finds what
    /// its regex finds. A second matcher whose regex finds nothing agrees on
    /// ASCII haystacks, so the scan answered.
    #[test]
    fn an_end_run_finds_what_its_regex_finds_over_the_corpus() {
        let lines = corpus_lines();
        let joined: Vec<String> = lines.chunks(3).map(|three| three.join("\n")).collect();
        let (mut plain, mut wrapped, mut compared) = (0_usize, 0_usize, 0_usize);
        for (reading, builder) in run_builders() {
            for pattern in RUNS {
                let Ok(mut m) = builder.build(pattern) else {
                    continue;
                };
                if !has_run(&mut m) {
                    continue;
                }
                if matches!(m.plan, Plan::LineEnd(_)) {
                    wrapped += 1;
                } else {
                    plain += 1;
                }
                let reference = by_regex(builder.build(pattern).unwrap());
                let alone = run_alone(builder.build(pattern).unwrap());
                let texts = RUN_HAYS.iter().map(|h| (*h).to_owned());
                for hay in texts
                    .chain(lines.iter().cloned())
                    .chain(joined.iter().cloned())
                {
                    for hay in endings(&hay) {
                        let label = format!("{reading} {pattern:?} on {hay:?}");
                        assert_run_same(&m, &reference, hay.as_bytes(), &label);
                        if hay.is_ascii() {
                            assert_run_same(&alone, &reference, hay.as_bytes(), &label);
                        }
                        compared += 1;
                    }
                }
                for base in RUN_BYTES {
                    for hay in ending_bytes(base) {
                        let label = format!("{reading} {pattern:?} on {hay:?}");
                        assert_run_same(&m, &reference, &hay, &label);
                        compared += 1;
                    }
                }
            }
        }
        println!("end runs: {plain} plain, {wrapped} wrapped, {compared} haystacks");
        assert!(plain >= 15, "{plain} plain end runs");
        assert!(wrapped >= 60, "{wrapped} wrapped end runs");
    }

    /// A haystack with a byte past ASCII where the last class may hold one is
    /// the regex's.
    #[test]
    fn a_wide_byte_in_the_run_goes_to_the_regex() {
        let m = StrMatcher::new(r"[^ ]+$").unwrap();
        let hay = "a \u{e9}\u{e9}".as_bytes();
        assert_eq!(m.find(hay).map(|g| (g.start, g.end)), Some((2, 6)));
        assert_eq!(m.find(b"a \xFF\xFF").map(|g| (g.start, g.end)), None);
        assert_eq!(m.find(b"a b\xFFc").map(|g| (g.start, g.end)), Some((4, 5)));
        let ascii = StrMatcher::builder()
            .ascii_classes(true)
            .build(r"\S+$")
            .unwrap();
        assert_eq!(
            ascii.find("\u{e9} ab".as_bytes()).map(|g| (g.start, g.end)),
            Some((3, 5))
        );
    }

    mod random {
        use proptest::prelude::*;

        use super::*;

        /// Each chain under each reading of `$`, built once, with the same
        /// built on its regex.
        static PAIRS: std::sync::LazyLock<Vec<(String, StrMatcher, StrMatcher)>> =
            std::sync::LazyLock::new(|| {
                let mut pairs = Vec::new();
                for (reading, builder) in run_builders() {
                    for pattern in RUNS {
                        let Ok(mut m) = builder.build(pattern) else {
                            continue;
                        };
                        if has_run(&mut m) {
                            let reference = by_regex(builder.build(pattern).unwrap());
                            pairs.push((format!("{reading} {pattern:?}"), m, reference));
                        }
                    }
                }
                pairs
            });

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]

            #[test]
            fn an_end_run_agrees_with_its_regex_on_random_bytes(
                hay in prop::collection::vec(
                    prop::sample::select(vec![
                        b'a', b'b', b'x', b'1', b'f', b'-', b':', b' ', b'=', b'\n', b'\r',
                        0xC3, 0xA9, 0x85, 0xC2, 0xFF, 0xE2, 0x80, 0xA8,
                    ]),
                    0..14,
                ),
            ) {
                for (label, m, reference) in PAIRS.iter() {
                    assert_run_same(m, reference, &hay, label);
                }
            }
        }
    }
}

/// A chain of literals and class runs against the regex crate.
mod chains {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::line_end_cut::corpus_lines;
    use super::*;
    use crate::sub::strmatch::strmatch::plan::{Plan, ShapeOp};

    fn planned(m: &StrMatcher) -> bool {
        m.plan.chain().is_some()
    }

    /// `m` with a regex that finds nothing behind its chain.
    fn alone(mut m: StrMatcher) -> StrMatcher {
        m.plan = match m.plan {
            Plan::Shape(ShapeOp::Chain(chain)) => {
                Plan::Shape(ShapeOp::Chain(Box::new(chain.with_failing_fallback())))
            }
            plan => plan,
        };
        m
    }

    type Spans = Vec<Option<(usize, usize)>>;

    /// Every search of `m` on `hay` is the regex crate's.
    fn agree(m: &StrMatcher, reference: &regex::bytes::Regex, hay: &[u8]) {
        let label = format!("{} on {}", reference.as_str(), hay.escape_ascii());
        let span = |g: Match| (g.start, g.end);
        let theirs = |g: regex::bytes::Match<'_>| (g.start(), g.end());
        assert_eq!(m.is_match(hay), reference.is_match(hay), "is_match {label}");
        assert_eq!(
            m.find(hay).map(span),
            reference.find(hay).map(theirs),
            "find {label}"
        );
        let got: Vec<_> = m.find_iter(hay).map(span).collect();
        let want: Vec<_> = reference.find_iter(hay).map(theirs).collect();
        assert_eq!(got, want, "find_iter {label}");
        let mut each = Vec::new();
        m.each_match(hay, None, |g| {
            each.push(span(g));
            true
        });
        assert_eq!(each, want, "each_match {label}");
        let got: Vec<Spans> = m
            .captures_iter(hay)
            .map(|c| (0..m.group_len()).map(|i| c.get(i).map(span)).collect())
            .collect();
        let want: Vec<Spans> = reference
            .captures_iter(hay)
            .map(|c| c.iter().map(|g| g.map(theirs)).collect())
            .collect();
        assert_eq!(got, want, "captures {label}");
        for at in (0..=hay.len()).step_by(1 + hay.len() / 16) {
            let got = m.try_find_from(hay, at).unwrap().map(span);
            let want = reference.find_at(hay, at).map(theirs);
            assert_eq!(got, want, "from {at} {label}");
            let first: Option<Spans> = reference
                .captures_at(hay, at)
                .map(|c| c.iter().map(|g| g.map(theirs)).collect());
            let start = first.clone().filter(|g| g[0].is_some_and(|g| g.0 == at));
            // Where a start has one way to match, no other match reaches the end.
            let whole = start
                .clone()
                .filter(|g| g[0].is_some_and(|g| g.1 == hay.len()));
            for (hold, want) in [
                (Hold::Anywhere, first),
                (Hold::Start, start),
                (Hold::Whole, whole),
            ] {
                if hold == Hold::Whole && !m.plan.one_way() {
                    continue;
                }
                let mut spans = vec![None; m.group_len()];
                let found = m.try_spans_at(hay, at, hold, &mut spans).unwrap();
                let got = found.then(|| spans.into_iter().map(|g| g.map(span)).collect());
                assert_eq!(got, want, "{hold:?} at {at} {label}");
            }
        }
    }

    /// [`agree`], with the walk alone where the tier says no text needs the regex, and a search
    /// that ends before the text does against the engine's own.
    fn agree_all(m: &StrMatcher, reference: &regex::bytes::Regex, texts: &[&[u8]]) {
        let pattern = reference.as_str();
        let bytes = regex_automata::util::syntax::Config::new().utf8(false);
        let engine = regex_automata::meta::Regex::builder()
            .configure(regex_automata::meta::Config::new().utf8_empty(false))
            .syntax(bytes)
            .build(pattern)
            .unwrap();
        let unaided = (m.tier() == Tier::Byte && m.reason() == "byte:chain")
            .then(|| alone(StrMatcher::new(pattern).unwrap()));
        for hay in texts {
            agree(m, reference, hay);
            if let Some(unaided) = &unaided {
                agree(unaided, reference, hay);
            }
            for (from, to) in [(0, hay.len() / 2), (hay.len() / 3, hay.len() * 2 / 3)] {
                let input = regex_automata::Input::new(hay).range(from..to);
                let want = engine.find(input).map(|g| (g.start(), g.end()));
                let got = m.find_within(hay, from, to).map(|g| (g.start, g.end));
                assert_eq!(
                    got,
                    want,
                    "{from}..{to} {pattern} on {}",
                    hay.escape_ascii()
                );
            }
        }
    }

    #[test]
    fn a_chain_is_a_pattern_whose_runs_end_in_one_place() {
        let reason = |pattern: &str| StrMatcher::new(pattern).unwrap().reason();
        for pattern in [
            r"[0-9]+",
            r"([a-z]+)=([0-9]+)",
            r"^[a-z0-9_-]+$",
            r"\d{4}-\d{2}-\d{2}",
            r"(?:\d{1,3}\.){3}\d{1,3}",
            r#""[^"]*""#,
            r"^\s+",
            r"[a-z]+?=[0-9]*",
            r"(?P<k>\w+)\s*:\s*(?P<v>\w+)",
            r"/\*[^*]*\*/",
            r"[a-z]{2}[a-z0-9]+",
            // A run ends at the text after it.
            r#"".*?""#,
            r#"".+?" x*"#,
            r"\[(.*)\]",
            r"a(.*?)b(.*?)--",
            r"^(.*)/(.*)",
            r"(?s)<!--.*?-->",
        ] {
            assert_eq!(reason(pattern), "byte:chain", "{pattern}");
        }
        for pattern in [
            // A run may give a character back.
            r"\w+\d",
            r"\s*\S*\s+x",
            r"[a-z]{1,3}[a-z0-9]+",
            // As few as it can is not as many as fit.
            r"[a-z]+?",
            r"x[a-z]*?[0-9]*",
            // A later end may match where the first or the last doesn't.
            r"<.*?>$",
            r"<.*?>[0-9]",
            r"<.*>.*;",
            r"<\S*?>[a-z>]*?;",
            r"(?s)<.*>.*;",
            // It can match nothing.
            r"[a-z]*",
            r"[a-z]*[0-9]*",
            r"(?:[a-z]+=)?[0-9]+",
            r"([a-z]=)+",
            r"\b[a-z]+",
            r"[a-z]+=|[0-9]+;",
            // Most starts fail.
            r"([a-z])([A-Z])",
            r"(\w+)\s+(\d+)",
            r"\s{2,}",
            // Only its end is fixed, and its bytes aren't all in the last run.
            r"\.[a-z]+$",
        ] {
            assert!(!planned(&StrMatcher::new(pattern).unwrap()), "{pattern}");
        }
    }

    /// A chain is on the byte tier where no text sends it to the regex, which a gate below the
    /// regex tier takes.
    #[test]
    fn a_chain_some_text_sends_to_the_regex_is_on_its_tier() {
        let build = |pattern: &str| {
            StrMatcher::builder()
                .min_tier(Tier::LiteralSet)
                .on_below_min(OnBelowMin::Reject)
                .build(pattern)
        };
        for pattern in [
            "[0-9]+",
            "[A-Z][a-z0-9]*",
            "[0-9]*:",
            "=[0-9]*",
            "^([a-z]+)=([0-9]+)$",
            r"\w+=\S+$",
        ] {
            let m = build(pattern).unwrap();
            assert_eq!((m.tier(), m.hint()), (Tier::Byte, ""), "{pattern}");
        }
        for pattern in [
            r"\d+",
            r"(\w+)=(\d+)!",
            r"^\w+",
            r#""[^"]*""#,
            // Starts that fail add up.
            "[0-9]+:",
            "([a-z]+)=([0-9]+)",
            "[0-9]{4}",
            "[0-9]*[A-Z]+",
            "[0-9]*[a-z]*:",
            "[0-9]{4}-[0-9]{2}",
        ] {
            let Err(BuildError::TierTooLow {
                got, reason, hint, ..
            }) = build(pattern)
            else {
                panic!("{pattern} passes the gate");
            };
            assert_eq!((got, reason), (Tier::Regex, "byte:chain"), "{pattern}");
            assert!(!hint.is_empty(), "{pattern}");
            let cost = |pattern: &str| format!("{:?}", StrMatcher::new(pattern).unwrap().cost());
            assert_eq!(cost(pattern), cost(r"\bfoo"), "{pattern}");
        }
    }

    /// The walk answers with no regex for each line of the corpus that is ASCII.
    #[test]
    fn a_chain_reads_the_corpus_with_no_regex() {
        let mut compared = 0;
        for pattern in [
            r"[0-9]+",
            r"([a-z]+)=([0-9]+)",
            r"(\d{4})-(\d\d)-(\d\d)",
            r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})",
            r#""([^"]*)""#,
            r"\[([^\]]+)\]",
            r"^(\S+) (\S+)",
            r"[A-Z][a-z]+",
            r"(\w+)://([^/ ]+)",
        ] {
            let m = StrMatcher::new(pattern).unwrap();
            assert!(planned(&m), "{pattern}");
            let reference = regex::bytes::Regex::new(pattern).unwrap();
            let unaided = alone(StrMatcher::new(pattern).unwrap());
            for line in corpus_lines() {
                agree(&m, &reference, line.as_bytes());
                if line.is_ascii() {
                    agree(&unaided, &reference, line.as_bytes());
                    compared += 1;
                }
            }
        }
        assert!(compared > 100, "{compared} lines");
    }

    /// A group the parser drops, as it is repeated zero times, keeps its number, and so does each
    /// group after it, on every plan and in every dialect.
    #[test]
    fn a_group_keeps_the_number_the_pattern_gave_it() {
        let patterns = [
            "(a){0}([0-9]+)",
            "(a){0,0}([0-9]+)=(b){0}([a-z]+)",
            "(?:(a)){0}([0-9]+)",
            "(?:(a)(b)){0}([0-9]+)",
            "^(a){0}([0-9]+)$",
            "(?:(a){0}x)([0-9]+)",
            "((a){0}x)([0-9]+)",
            "()([0-9]+)",
            "(a){2}([0-9]+)",
            "(a)?([0-9]+)",
            "(?<k>a){0}(?<v>[0-9]+)",
            "(?P<k>a){0}(?P<v>[0-9]+)",
            r"(a){0}([a-z]+)=(\S+)$",
            // Plans that aren't a chain.
            "(a){0}(x)",
            "(a){0}(12|34)",
            "(a){0}(aa)$",
            "^(a){0}(aa)",
            "(a){0}((?i)AA)",
            r"(a){0}\b([a-z0-9]+)",
            "(?:(a){0}([0-9])){2}",
            "(?:(a){0}([0-9])|(x))+",
        ];
        let dialects = [
            Dialect::Rust,
            Dialect::Java,
            Dialect::Pcre,
            Dialect::Python,
            Dialect::JavaScript,
        ];
        let swap = |m: &StrMatcher| m.replacement("[$1-$2-$3]", ReplaceSyntax::Rust);
        let mut read = [0; 5];
        for pattern in patterns {
            let reference = regex::bytes::Regex::new(pattern).unwrap();
            // The lookahead holds on every text here, and only the backtracking tier reads it.
            for (i, look) in (0..10).map(|i| (i / 2, i % 2 == 1)) {
                let builder = StrMatcher::builder().dialect(dialects[i]);
                #[cfg(feature = "backtracking")]
                let builder = builder.backtracking(look);
                let end = if look { "(?!~)" } else { "" };
                let Ok(m) = builder.build(&format!("{pattern}{end}")) else {
                    continue;
                };
                read[i] += 1;
                for hay in ["123", "x1 aa12 34", "12=ab", "aa=1", "aa", "", "=\u{2014}1"] {
                    let hay = hay.as_bytes();
                    let label = format!("{pattern:?} as {:?} on {hay:?}", dialects[i]);
                    let got: Vec<Spans> = m
                        .captures_iter(hay)
                        .map(|c| (0..5).map(|i| c.get(i).map(|g| (g.start, g.end))).collect())
                        .collect();
                    let want: Vec<Spans> = reference
                        .captures_iter(hay)
                        .map(|c| {
                            (0..5)
                                .map(|i| c.get(i).map(|g| (g.start(), g.end())))
                                .collect()
                        })
                        .collect();
                    assert_eq!(got, want, "{label}");
                    let first = m.captures(hay).map(|c| c.get(2).map(|g| (g.start, g.end)));
                    assert_eq!(first, want.first().map(|c| c[2]), "{label}");
                    let swapped = reference.replace_all(hay, &b"[$1-$2-$3]"[..]);
                    assert_eq!(m.replace_all(hay, &swap(&m)), swapped, "{label}");
                    let pieces: Vec<_> = reference.split(hay).collect();
                    assert_eq!(m.split(hay).collect::<Vec<_>>(), pieces, "{label}");
                }
            }
        }
        // JavaScript's reader refuses a group repeated zero times.
        let least = [18, 18, 18, 18, 3];
        assert!(
            read.iter().zip(least).all(|(&read, least)| read >= least),
            "{read:?}"
        );
    }

    /// Starts that keep failing go to the regex, whose search is linear.
    #[test]
    fn a_text_of_failing_starts_goes_to_the_regex() {
        for (pattern, unit, last) in [
            ("<[a-z]+>[^;]+;", "<a>", "<b>c"),
            ("<[a-z]+>;", "<a>", "<b>;"),
            ("([0-9])([A-Z])", "1", "1B"),
            (r"\[[^\]]*\]\(", "[a]", "[b]("),
            (r"[0-9]+baba", "ab", "1baba"),
            ("<(.*?)>;", "<a>\n", "<b>;"),
            ("<(.*);;", "<;\n", "<b;;"),
        ] {
            let hay = unit.repeat(5_000) + last;
            let m = StrMatcher::new(pattern).unwrap();
            assert!(planned(&m), "{pattern}");
            let reference = regex::bytes::Regex::new(pattern).unwrap();
            agree(&m, &reference, hay.as_bytes());
            let unaided = alone(StrMatcher::new(pattern).unwrap());
            assert_eq!(unaided.find(hay.as_bytes()), None, "{pattern}");
        }
    }

    /// The regex takes over after any number of failed starts and finds the match right after them.
    #[test]
    fn a_search_that_goes_to_the_regex_misses_no_match() {
        for (pattern, unit, last) in [
            ("([a-z]+)=([a-z]+)!", "ab=", "ab=cd!"),
            ("[a-z]{2,3}=([a-z]+)!", "ab=", "ab=cd!"),
            ("=([a-z]+)!", "=ab", "=ab!"),
            ("[a-z]*[0-9]{2}=([a-z]*);", "a1=", "ab12=x;"),
            ("[a-z]{3}a[0-9]", "ba", "bbba1"),
            ("([0-9]{4})", "12 ", "1234"),
            (r"(\w+)=(\d+)!", "a=", "\u{e9}a=1!"),
            (r"(\w+)=(\d+)!", "a=", "\u{4e2d}a=1!"),
        ] {
            let reference = regex::bytes::Regex::new(pattern).unwrap();
            let warm = StrMatcher::new(pattern).unwrap();
            assert!(planned(&warm), "{pattern}");
            // Its regex is a lazy DFA from here on.
            let cold = unit.repeat(20_000);
            warm.plan.chain().unwrap().buy_rung(cold.as_bytes());
            let missed = |count| {
                let unaided = alone(StrMatcher::new(pattern).unwrap());
                unaided
                    .find((unit.repeat(count) + last).as_bytes())
                    .is_none()
            };
            assert!((0..40).any(missed), "{pattern} never reaches its regex");
            for count in 0..40 {
                let hay = unit.repeat(count) + last;
                for m in [&warm, &StrMatcher::new(pattern).unwrap()] {
                    agree(m, &reference, hay.as_bytes());
                }
            }
        }
    }

    /// The text that ends a run is found wherever it stands against the end of each look for it.
    #[test]
    fn a_text_across_the_end_of_a_look_ends_its_run() {
        for (pattern, text) in [
            ("<([a-z]*?)x--", "x--"),
            ("<(.*?)x--", "x--"),
            ("<(.*)x-", "x-"),
        ] {
            let m = StrMatcher::new(pattern).unwrap();
            assert!(planned(&m), "{pattern}");
            let reference = regex::bytes::Regex::new(pattern).unwrap();
            for run in (250..260).chain(1_018..1_028).chain([0, 5_000]) {
                let tails = ["", "a", &"a".repeat(6_000)];
                for (wide, tail) in ["", "\u{e9}", "\u{4e2d}", "\u{1f600}"]
                    .iter()
                    .flat_map(|wide| tails.map(|tail| (wide, tail)))
                {
                    let hay = format!("<{}{wide}{text}{tail}", "a".repeat(run));
                    let find = reference.find(hay.as_bytes()).map(|g| (g.start(), g.end()));
                    let found = alone(StrMatcher::new(pattern).unwrap()).find(hay.as_bytes());
                    assert_eq!(
                        found.map(|g| (g.start, g.end)),
                        find,
                        "{pattern} after {run}"
                    );
                }
            }
        }
    }

    const CLASSES: [&str; 17] = [
        "[a-c]",
        "[0-9]",
        r"\d",
        r"\w",
        r"\s",
        r"\S",
        ".",
        "[^=]",
        "[^a]",
        "[ =]",
        "[b-z0]",
        r"(?-u:\w)",
        r"[\x{e9}a]",
        r"(?-u:[^=])",
        r"(?-u:\xA9)",
        "(?s:.)",
        "(?s-u:.)",
    ];
    const TEXTS: [&str; 11] = [
        "=",
        "a",
        "ab",
        ": ",
        "\u{e9}",
        "1.2",
        "aa",
        "==",
        "x",
        "\u{4e2d}",
        "a\u{4e2d}",
    ];
    const COUNTS: [&str; 11] = [
        "", "", "+", "*", "?", "{2}", "{1,3}", "{2,}", "+?", "*?", "{3,20}",
    ];
    /// Groups that hold no text, or that a match may leave unset.
    const GROUPS: [&str; 8] = [
        "(a){0}",
        "(a){0}(b){0}",
        "(a){0,0}",
        "(?:(a)(b)){0}",
        "((a){0})",
        "()",
        "(a){1}",
        "(a)?",
    ];
    const PIECES: [&str; 18] = [
        "a", "b", "ab", "aa", "z", "0", "12", "=", "==", ": ", " ", "\n", ".", "x", "\u{e9}",
        "\u{663}", "\u{2003}", "\u{4e2d}",
    ];

    /// A pattern of a few parts, many of them chains.
    fn pattern() -> impl Strategy<Value = String> {
        let class = (0..CLASSES.len(), 0..COUNTS.len())
            .prop_map(|(class, count)| format!("{}{}", CLASSES[class], COUNTS[count]));
        let text = (0..TEXTS.len()).prop_map(|text| regex::escape(TEXTS[text]));
        let part = prop_oneof![3 => class, 2 => text];
        let empty = (0..GROUPS.len()).prop_map(|group| GROUPS[group].to_owned());
        let part = prop_oneof![9 => part, 1 => empty];
        let grouped = (part, 0..6_u8, 0..3_usize);
        (prop::collection::vec(grouped, 1..6), 0..8_u8).prop_map(|(parts, anchors)| {
            let mut out = String::new();
            if anchors & 5 == 1 {
                out.push('^');
            }
            let mut open = 0;
            for (part, group, close) in parts {
                if group < 2 {
                    out.push('(');
                    open += 1;
                }
                if group == 5 {
                    let _ = write!(out, "(?:{part}){{2}}");
                } else {
                    out.push_str(&part);
                }
                let close = close.min(open);
                out.push_str(&")".repeat(close));
                open -= close;
            }
            out.push_str(&")".repeat(open));
            if anchors & 6 == 2 {
                out.push('$');
            }
            out
        })
    }

    /// A text of the pieces above, or a few of them over and over, so starts keep failing for
    /// long enough to go to the regex.
    fn text() -> impl Strategy<Value = String> {
        let count = prop_oneof![2..20_usize, 20..400_usize];
        let long = (short_text(), count, short_text());
        let long = long.prop_map(|(unit, count, last)| {
            let count = count.min(4096 / unit.len().max(1));
            unit.repeat(count) + &last
        });
        prop_oneof![7 => short_text(), 1 => long]
    }

    /// Texts of the pieces above, each repeated, so a run crosses a vector step.
    fn short_text() -> impl Strategy<Value = String> {
        let count = prop_oneof![6 => 1..3_usize, 1 => 15..40_usize];
        let pieces = prop::collection::vec((0..PIECES.len(), count), 0..12);
        (any::<bool>(), pieces).prop_map(|(ascii, pieces)| {
            let mut out = String::new();
            for (piece, count) in pieces {
                let piece = PIECES[piece];
                if !ascii || piece.is_ascii() {
                    out.push_str(&piece.repeat(count));
                }
            }
            out
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            max_global_rejects: 1_000_000,
            ..ProptestConfig::default()
        })]

        #[test]
        fn a_generated_chain_finds_what_the_regex_crate_finds(
            pattern in pattern(),
            texts in prop::collection::vec(text(), 4),
            cut in any::<prop::sample::Index>(),
        ) {
            let m = StrMatcher::new(&pattern).unwrap();
            prop_assume!(planned(&m));
            let reference = regex::bytes::Regex::new(&pattern).unwrap();
            let ended = regex::bytes::Regex::new(&format!(r"(?:{pattern})\z")).unwrap();
            for text in &texts {
                let hay = text.as_bytes();
                let want = ended.find(hay).is_some_and(|m| m.start() == 0);
                let got = m.try_spans_at(hay, 0, Hold::Whole, &mut [None]);
                prop_assert_eq!(got, Ok(want), "{} on {:?}", pattern, text);
            }
            let mut texts: Vec<_> = texts.iter().map(String::as_bytes).collect();
            // Bytes cut inside a character.
            texts.push(&texts[0][cut.index(texts[0].len() + 1)..]);
            agree_all(&m, &reference, &texts);
        }

        /// Runs of any character, each before a text it may hold, where only one end may match.
        #[test]
        fn a_run_to_the_text_after_it_finds_what_the_regex_crate_finds(
            parts in prop::collection::vec((0..CLASSES.len(), 0..6_usize, 0..TEXTS.len()), 1..4),
            (head, tail) in (0..TEXTS.len() + 1, 0..CLASSES.len() + 1),
            texts in prop::collection::vec(text(), 4),
            cut in any::<prop::sample::Index>(),
        ) {
            let texts_of = |i: usize| TEXTS.get(i).map_or_else(String::new, |t| regex::escape(t));
            let mut pattern = texts_of(head);
            for (class, count, text) in parts {
                let count = ["*?", "+?", "*?", "*", "+", "{2,}?"][count];
                let _ = write!(pattern, "({}{count}){}", CLASSES[class], texts_of(text));
            }
            if let Some(class) = CLASSES.get(tail) {
                let _ = write!(pattern, "{class}*");
            }
            let m = StrMatcher::new(&pattern).unwrap();
            let reference = regex::bytes::Regex::new(&pattern).unwrap();
            let mut texts: Vec<_> = texts.iter().map(String::as_bytes).collect();
            texts.push(&texts[0][cut.index(texts[0].len() + 1)..]);
            agree_all(&m, &reference, &texts);
        }

        /// Runs and the text after them share characters past ASCII, where a match held to all
        /// of the text may not be the first.
        #[test]
        fn a_chain_past_ascii_matches_all_of_what_the_regex_crate_does(
            parts in prop::collection::vec((0..4_usize, 0..5_usize, 0..4_usize), 1..3),
            text in prop::collection::vec(prop::sample::select(vec!['\u{e9}', '\u{e9}', '\u{fc}', '\u{20ac}', 'a', ',']), 0..7),
        ) {
            let mut pattern = String::from("^");
            for (class, count, text) in parts {
                let class = [r"\S", r"\w", "[^,]", "\u{e9}"][class];
                let count = ["+?", "*?", "{1,3}?", "+", "{2}"][count];
                let text = ["\u{e9}", "(\u{fc})", "", ","][text];
                let _ = write!(pattern, "({class}{count}){text}");
            }
            let text: String = text.into_iter().collect();
            let m = StrMatcher::new(&pattern).unwrap();
            let ended = regex::Regex::new(&format!(r"\A(?:{pattern})\z")).unwrap();
            let want: Option<Spans> = ended
                .captures(&text)
                .map(|c| c.iter().map(|g| g.map(|g| (g.start(), g.end()))).collect());
            let mut spans = vec![None; m.group_len()];
            let found = m.try_spans_at(text.as_bytes(), 0, Hold::Whole, &mut spans).unwrap();
            let got = found.then(|| spans.iter().map(|g| g.map(|g| (g.start, g.end))).collect());
            prop_assert_eq!(got, want, "{} on {:?}", pattern, text);
        }

        #[test]
        fn a_generated_set_of_chains_finds_what_the_regex_crate_finds(
            patterns in prop::collection::vec(pattern(), 2..12),
            texts in prop::collection::vec(text(), 4),
        ) {
            let chain = |p: &String| planned(&StrMatcher::new(p).unwrap());
            let patterns: Vec<String> = patterns.into_iter().filter(chain).collect();
            prop_assume!(patterns.len() > 1);
            let set = StrMatcherSet::new(&patterns).unwrap();
            let apart: Vec<_> =
                patterns.iter().map(|p| regex::bytes::Regex::new(p).unwrap()).collect();
            for text in &texts {
                let hay = text.as_bytes();
                let mut want: Vec<_> = apart
                    .iter()
                    .enumerate()
                    .flat_map(|(i, re)| re.find_iter(hay).map(move |m| (m.start(), i, m.end())))
                    .collect();
                want.sort_unstable();
                let place = |m: SetMatch| (m.start, m.index, m.end);
                let mut got: Vec<_> = set.find_iter(hay).map(place).collect();
                got.sort_unstable();
                prop_assert_eq!(set.is_match(hay), !want.is_empty(), "{:?}", patterns);
                prop_assert_eq!(set.find(hay).map(place), want.first().copied(), "{:?}", patterns);
                prop_assert_eq!(got, want, "{:?}", patterns);
            }
        }
    }
}

/// meta's dense DFA gate, raised by two states a capture group.
mod dense_state_limit {
    use regex_automata::nfa::thompson::{self, WhichCaptures};
    use regex_syntax::hir::Hir;

    use super::line_end_cut::{corpus_lines, dialects, fixture};
    use super::*;
    use crate::sub::strmatch::strmatch::classify::{DENSE_DEFAULT, dense_state_limit};

    const KV: &str = r"([^=]+)=([^;]+)(;|$)";

    fn nfa_states(hir: &Hir, which: WhichCaptures) -> usize {
        thompson::Compiler::new()
            .configure(thompson::Config::new().which_captures(which))
            .build_from_hir(hir)
            .unwrap()
            .states()
            .len()
    }

    /// A group adds exactly two forward NFA states over ASCII classes, and at
    /// least two where a repeat copies it or a Unicode class compiles
    /// apart. An upstream change to capture states fails here.
    #[test]
    fn a_group_adds_two_nfa_states() {
        for (pattern, groups, exact) in [
            (KV, 3, true),
            (r"^[^,]+(?:,[^,]+)*$", 0, true),
            (r"(?P<k>\w+)=(?P<v>\S*)", 2, false),
            (r"(?P<k>[a-z]+)=(?P<v>[a-z0-9]*)", 2, true),
            (r"(a|b)*c", 1, true),
            (r"(ab){2,3}", 1, false),
        ] {
            let hir = regex_syntax::parse(pattern).unwrap();
            assert_eq!(
                hir.properties().explicit_captures_len(),
                groups,
                "{pattern}"
            );
            let extra =
                nfa_states(&hir, WhichCaptures::All) - nfa_states(&hir, WhichCaptures::Implicit);
            if exact {
                assert_eq!(extra, 2 * groups, "{pattern}");
            } else {
                assert!(extra >= 2 * groups, "{pattern}: {extra}");
            }
        }
    }

    /// The kv pattern's limit is meta's default plus 6, and its forward NFA
    /// fits under it. A pattern with no group keeps the default.
    #[test]
    fn the_kv_pattern_fits_the_raised_limit() {
        let default = regex_automata::meta::Config::new()
            .get_dfa_state_limit()
            .unwrap();
        let kv = regex_syntax::parse(KV).unwrap();
        assert_eq!(dense_state_limit(&kv), Some(default + 6));
        assert!(nfa_states(&kv, WhichCaptures::All) <= default + 6);
        assert!(nfa_states(&kv, WhichCaptures::All) > default);
        let none = regex_syntax::parse(r"[^=]+=[^;]+(?:;|$)").unwrap();
        assert_eq!(dense_state_limit(&none), Some(default));
    }

    fn spans(m: &StrMatcher, hay: &[u8]) -> (Vec<Match>, Vec<Vec<Option<Match>>>) {
        let found = m.find_iter(hay).collect();
        let groups = m
            .captures_iter(hay)
            .map(|c| (0..c.group_len()).map(|i| c.get(i)).collect())
            .collect();
        (found, groups)
    }

    /// Every fixture pattern of every dialect, built with the raised limit
    /// and with meta's default, finds the same spans and groups on the
    /// fixture's haystacks, real log lines, invalid UTF-8 and the empty
    /// haystack.
    #[test]
    fn the_raised_limit_finds_what_the_default_finds() {
        let mut hays: Vec<Vec<u8>> = corpus_lines().into_iter().map(String::into_bytes).collect();
        hays.extend([
            Vec::new(),
            b"a=\xff\xfe;b=\xc3".to_vec(),
            b"\x80key=value\n".to_vec(),
        ]);
        let (mut patterns_run, mut compared) = (0_usize, 0_usize);
        for (dialect, text) in dialects() {
            let (patterns, fixture_hays) = fixture(text);
            let builder = StrMatcher::builder().dialect(dialect);
            for pattern in &patterns {
                let Ok(raised) = builder.build(pattern) else {
                    continue;
                };
                DENSE_DEFAULT.with(|on| on.set(true));
                let default = builder.build(pattern);
                DENSE_DEFAULT.with(|on| on.set(false));
                let default = default.unwrap();
                patterns_run += 1;
                let all = fixture_hays
                    .iter()
                    .map(String::as_bytes)
                    .chain(hays.iter().map(Vec::as_slice));
                for hay in all {
                    assert_eq!(
                        spans(&raised, hay),
                        spans(&default, hay),
                        "{dialect:?} {pattern:?} on {:?}",
                        String::from_utf8_lossy(hay)
                    );
                    compared += 1;
                }
            }
        }
        println!("{patterns_run} patterns, {compared} pattern and haystack pairs");
        assert!(patterns_run >= 300, "{patterns_run} patterns");
    }
}

/// Every dialect fixture pattern's tier, reason and the minimum tiers it builds
/// under, held to a committed snapshot so a tier change shows in its diff.
mod tier_snapshot {
    use std::fmt::Write as _;
    use std::path::Path;

    use super::*;

    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    const SNAPSHOT: &str = "tiers.tsv";
    #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
    const SNAPSHOT: &str = "tiers-no-backtracking.tsv";

    /// The dialect a fixture file is answered in, none for the replace fixtures.
    fn dialect_of(file: &str) -> Option<Dialect> {
        if file.starts_with("replace_") {
            return None;
        }
        [
            ("python", Dialect::Python),
            ("pcre2", Dialect::Pcre),
            ("java", Dialect::Java),
            ("js", Dialect::JavaScript),
        ]
        .into_iter()
        .find(|(name, _)| file.contains(name))
        .map(|(_, dialect)| dialect)
    }

    /// `pattern` built as its dialect's fixture test builds it: PCRE2 and Python
    /// take the row's flags as a leading group, Java and JavaScript hold them.
    fn tiers(dialect: Dialect, flags: &str, pattern: &str) -> String {
        let text = if flags.is_empty() || !matches!(dialect, Dialect::Python | Dialect::Pcre) {
            pattern.to_owned()
        } else {
            format!("(?{flags}){pattern}")
        };
        let build = |min: Option<Tier>| {
            let builder = StrMatcher::builder().dialect(dialect);
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            let builder = builder.backtracking(true);
            let builder = match min {
                Some(tier) => builder.min_tier(tier).on_below_min(OnBelowMin::Reject),
                None => builder,
            };
            builder.build(&text)
        };
        let tier = build(None).map_or_else(
            |_| "refused".to_owned(),
            |m| format!("{:?} {}", m.tier(), m.reason()),
        );
        let mins: String = Tier::ALL
            .iter()
            .map(|t| if build(Some(*t)).is_ok() { '1' } else { '0' })
            .collect();
        format!("{tier}\t{mins}")
    }

    /// A tier that moves fails here, and `GRIPPO_UPDATE_TIERS=1` rewrites the
    /// snapshot so the move is in the change's diff.
    #[test]
    fn every_fixture_pattern_keeps_its_tier() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/dialect");
        let mut files: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| {
                Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "jsonl")
            })
            .collect();
        files.sort();
        let mut got = String::new();
        for file in &files {
            let Some(dialect) = dialect_of(file) else {
                continue;
            };
            for line in std::fs::read_to_string(root.join(file)).unwrap().lines() {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                let Some(pattern) = row["pattern"].as_str() else {
                    continue;
                };
                let flags = row["flags"].as_str().unwrap_or_default();
                let tiers = tiers(dialect, flags, pattern);
                writeln!(got, "{file}\t{flags}\t{pattern:?}\t{tiers}").unwrap();
            }
        }
        let path = root.join(SNAPSHOT);
        if std::env::var_os("GRIPPO_UPDATE_TIERS").is_some() {
            std::fs::write(&path, &got).unwrap();
            return;
        }
        let want = std::fs::read_to_string(&path).unwrap_or_default();
        let moved: Vec<String> = want
            .lines()
            .zip(got.lines())
            .filter(|(was, now)| was != now)
            .take(20)
            .map(|(was, now)| format!("- {was}\n+ {now}"))
            .collect();
        assert!(
            want == got,
            "tiers moved, GRIPPO_UPDATE_TIERS=1 rewrites {SNAPSHOT} ({} rows were {}):\n{}",
            got.lines().count(),
            want.lines().count(),
            moved.join("\n")
        );
    }
}

// ---------------------------------------------------------------------------
// 13. The walk a dense literal scan switches to
// ---------------------------------------------------------------------------

mod walk {
    use aho_corasick::{AhoCorasick, Match, MatchKind};
    use proptest::prelude::*;

    use super::scan::{DFA_BYTES, Density, LiteralScan, Trace, Walker, dfa_estimate};
    use super::{StrMatcher, StrMatcherSet};
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, words};

    /// Each match's start, end and pattern id.
    type Found = Vec<(usize, usize, usize)>;

    fn listed(it: impl Iterator<Item = Match>) -> Found {
        it.map(|m| (m.start(), m.end(), m.pattern().as_usize()))
            .collect()
    }

    /// The walker's matches alone, each search from the last match's end.
    fn walked(w: &Walker, hay: &[u8]) -> Found {
        let mut at = 0;
        std::iter::from_fn(|| {
            let m = w.find_in(hay, at, hay.len())?;
            at = m.end();
            Some(m)
        })
        .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
        .collect()
    }

    /// aho-corasick in the caller's order: leftmost-first under `fold`, and
    /// leftmost-longest as a merged set builds it.
    fn references(words: &[String], fold: bool) -> Vec<(LiteralScan, AhoCorasick)> {
        let ac = |kind| {
            AhoCorasick::builder()
                .match_kind(kind)
                .ascii_case_insensitive(fold)
                .build(words)
                .unwrap()
        };
        let mut out = Vec::new();
        if let Some(scan) = LiteralScan::new(words, fold) {
            out.push((scan, ac(MatchKind::LeftmostFirst)));
        }
        if !fold {
            let scan = LiteralScan::longest(words, false).unwrap();
            out.push((scan, ac(MatchKind::LeftmostLongest)));
        }
        out
    }

    /// The switching iterator, the walk from the first byte and the walker
    /// alone against the references, as a pass flag and a message each.
    fn agree(words: &[String], fold: bool, hay: &[u8]) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        for (scan, ac) in references(words, fold) {
            let want = listed(ac.find_iter(hay));
            let Some(w) = scan.walker() else { continue };
            let mut forced = scan.find_iter(hay);
            forced.switch();
            for (name, got) in [
                ("switching", listed(scan.find_iter(hay))),
                ("walked from 0", listed(forced)),
                ("walker", walked(w, hay)),
            ] {
                let kind = ac.match_kind();
                out.push((
                    got == want,
                    format!("{kind:?} fold {fold} {name}: {got:?} vs {want:?}"),
                ));
            }
        }
        out
    }

    /// The first `max` bytes of a corpus file cut at a line end, and its
    /// lines each followed by 40 bytes no literal matches, so a scan of them
    /// switches both ways.
    fn heads(source: &str, path: &str, max: usize) -> [Vec<u8>; 2] {
        let log = file_bytes(source, path);
        let cut = log.len().min(max);
        let end = log[..cut]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(cut, |i| i + 1);
        let head = log[..end].to_vec();
        let spaced = head
            .split_inclusive(|&b| b == b'\n')
            .flat_map(|line| line.iter().copied().chain([b'~'; 40]))
            .collect();
        [head, spaced]
    }

    /// Words of the sshd, nginx and firewall logs, each searched on its own
    /// log's heads and on sshd's.
    fn corpus(max: usize) -> Vec<(Vec<String>, Vec<u8>)> {
        let mut out = Vec::new();
        for (source, path) in [
            ("own-syslog", "3164/sshd.log"),
            ("own-nginx", "access.log"),
            ("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log"),
        ] {
            let log = file_bytes(source, path);
            for n in [6, 17, 32, 64] {
                let w = words(&log, n);
                let sshd = heads("own-syslog", "3164/sshd.log", max);
                for hay in heads(source, path, max).into_iter().chain(sshd) {
                    out.push((w.clone(), hay));
                }
            }
        }
        out
    }

    /// Test 1 on the corpus: every engine agrees with the references.
    #[test]
    fn walk_agrees_on_the_corpus_heads() {
        for (words, hay) in corpus(4096) {
            for fold in [false, true] {
                for (ok, msg) in agree(&words, fold, &hay) {
                    assert!(ok, "{} words: {msg}", words.len());
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// Test 1 on generated sets: words from a small alphabet, so many
        /// start one another, with fillers short enough to switch and long
        /// enough to hand back.
        #[test]
        fn walk_agrees_with_the_references(
            words in prop::collection::vec("[aqbr1A]{1,6}", 2..48),
            picks in prop::collection::vec(
                (0..48usize, prop::sample::select(vec!["", " ", "q", "A1", "~~~~~~~~~~~~~~~~~~~~"])),
                0..80,
            ),
            fold in any::<bool>(),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            for (ok, msg) in agree(&words, fold, &hay) {
                prop_assert!(ok, "{}", msg);
            }
            let re = regex::bytes::RegexBuilder::new(
                &words.iter().map(|w| regex::escape(w)).collect::<Vec<_>>().join("|"),
            )
            .case_insensitive(fold)
            .unicode(false)
            .build()
            .unwrap();
            let want: Vec<(usize, usize)> = re.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
            if let Some(scan) = LiteralScan::new(&words, fold) {
                let got: Vec<(usize, usize)> = scan.find_iter(&hay).map(|m| (m.start(), m.end())).collect();
                prop_assert_eq!(got, want);
            }
        }
    }

    /// Test 3: the walker finds Teddy's match in every span of short
    /// haystacks, where the walk can end on either side of a match.
    #[test]
    fn walker_keeps_inside_every_span() {
        let mut walked = 0;
        for (words, hay) in corpus(160) {
            for fold in [false, true] {
                for (scan, _) in references(&words, fold) {
                    let Some(w) = scan.walker() else { continue };
                    walked += 1;
                    for from in 0..=hay.len() {
                        for to in from..=hay.len() {
                            assert_eq!(
                                w.find_in(&hay, from, to),
                                scan.find_in(&hay, from, to),
                                "{} words fold {fold} {from}..{to}",
                                words.len()
                            );
                        }
                    }
                }
            }
        }
        assert!(walked > 0);
    }

    /// Test 2: the walk forced at every match index, and the hand-back to
    /// Teddy at every byte the walk is in its start state, leave the matches
    /// as they were.
    #[test]
    fn every_switch_point_keeps_the_matches() {
        for (words, hay) in corpus(1024) {
            for fold in [false, true] {
                for (scan, ac) in references(&words, fold) {
                    let Some(w) = scan.walker() else { continue };
                    let want = listed(ac.find_iter(&hay));
                    let label = format!("{} words {:?} fold {fold}", words.len(), ac.match_kind());
                    for k in 0..=want.len() {
                        let mut it = scan.find_iter(&hay);
                        let mut got = listed(it.by_ref().take(k));
                        it.switch();
                        got.extend(listed(it));
                        assert_eq!(got, want, "{label} walk at match {k}");
                    }
                    for at in w.start_states(&hay) {
                        let before = want.iter().take_while(|m| m.1 <= at).count();
                        let mut it = scan.find_iter(&hay);
                        let mut got = listed(it.by_ref().take(before));
                        it.hand_back(at);
                        got.extend(listed(it));
                        assert_eq!(got, want, "{label} hand back at {at}");
                    }
                }
            }
        }
    }

    /// Test 5: 8 threads search one matcher, one merged set and one scan on
    /// text that switches both ways, until the scan's last rung is planned
    /// and 2 passes on, and each finds the references' matches every pass.
    #[test]
    fn threads_switch_on_one_matcher() {
        let [_, hay] = heads("own-syslog", "3164/sshd.log", usize::MAX);
        let log = file_bytes("own-syslog", "3164/sshd.log");
        let words = words(&log, 32);
        let re = regex::bytes::Regex::new(&words.join("|")).unwrap();
        let spans: Vec<(usize, usize)> = re.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
        let longest = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&words)
            .unwrap();
        let merged = listed(longest.find_iter(&hay));
        assert_ne!(spans, []);
        let m = StrMatcher::new(&words.join("|")).unwrap();
        let set = StrMatcherSet::new(&words).unwrap();
        let scan = LiteralScan::new(&words, false).unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let mut after = 0;
                    while after < 2 {
                        if scan.rungs_planned() == Some(2) {
                            after += 1;
                        }
                        let got: Vec<(usize, usize)> =
                            m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
                        assert_eq!(got, spans);
                        let got: Found = set
                            .find_iter(&hay)
                            .map(|g| (g.start, g.end, g.index))
                            .collect();
                        assert_eq!(got, merged);
                        let got: Vec<(usize, usize)> =
                            scan.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
                        assert_eq!(got, spans);
                    }
                });
            }
        });
    }

    fn triple(m: Match) -> (usize, usize, usize) {
        (m.start(), m.end(), m.pattern().as_usize())
    }

    /// Rules from no walk to a walk on every near match, each held to the
    /// references.
    fn rules() -> Vec<Density> {
        let mut out = Vec::new();
        for gap in [1, 16, 64] {
            for fill in [1, 24] {
                for trial in [0, 4] {
                    for step in [0, 4] {
                        for quiet in [2, 32] {
                            out.push(Density {
                                gap,
                                fill,
                                trial,
                                step,
                                quiet,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// Test 1 on the rule: no setting moves a match.
    #[test]
    fn every_rule_keeps_the_matches() {
        for (words, hay) in corpus(1024) {
            for fold in [false, true] {
                for (scan, ac) in references(&words, fold) {
                    if scan.walker().is_none() {
                        continue;
                    }
                    let want = listed(ac.find_iter(&hay));
                    for rule in rules() {
                        let got = listed(scan.find_iter(&hay).with_rule(rule));
                        assert_eq!(got, want, "{} words fold {fold} {rule:?}", words.len());
                    }
                }
            }
        }
    }

    /// Test 2: `next`, `fold`, `count` and the matcher's own loop agree,
    /// and so does `next` `k` times then `fold`.
    #[test]
    fn entry_points_agree() {
        for (words, hay) in corpus(1024) {
            for fold in [false, true] {
                for (scan, ac) in references(&words, fold) {
                    let want = listed(ac.find_iter(&hay));
                    let label = format!("{} words fold {fold} {:?}", words.len(), ac.match_kind());
                    let mut it = scan.find_iter(&hay);
                    let by_next: Found = std::iter::from_fn(|| it.next()).map(triple).collect();
                    assert_eq!(by_next, want, "next {label}");
                    assert_eq!(scan.find_iter(&hay).count(), want.len(), "count {label}");
                    for k in 0..=want.len() {
                        let mut it = scan.find_iter(&hay);
                        let head: Found = (0..k).map_while(|_| it.next()).map(triple).collect();
                        let got = it.fold(head, |mut v, m| {
                            v.push(triple(m));
                            v
                        });
                        assert_eq!(got, want, "next {k} then fold {label}");
                    }
                }
                if fold
                    || words
                        .iter()
                        .any(|w| w.bytes().any(|b| !b.is_ascii_alphanumeric()))
                {
                    continue;
                }
                let m = StrMatcher::new(&words.join("|")).unwrap();
                let mut each = Vec::new();
                m.each_match(&hay, None, |g| {
                    each.push((g.start, g.end));
                    true
                });
                let iter: Vec<(usize, usize)> =
                    m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
                assert_eq!(each, iter, "{} words each_match", words.len());
            }
        }
    }

    /// Words of a web firewall log that the sshd head never holds.
    fn firewall_words(n: usize) -> Vec<String> {
        let [head, _] = heads("own-syslog", "3164/sshd.log", 4096);
        let log = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let words: Vec<String> = words(&log, usize::MAX)
            .into_iter()
            .filter(|w| !head.windows(w.len()).any(|h| h == w.as_bytes()))
            .take(n)
            .collect();
        assert_eq!(words.len(), n);
        words
    }

    /// `hits`, then firewall words that neither start nor are started by
    /// one of them, 32 words in all.
    fn with_misses(hits: &[&str]) -> Vec<String> {
        let mut words: Vec<String> = hits.iter().map(|&w| w.to_owned()).collect();
        for w in firewall_words(64) {
            if words.len() == 32 {
                break;
            }
            if !hits.iter().any(|h| h.starts_with(&*w) || w.starts_with(h)) {
                words.push(w);
            }
        }
        words
    }

    /// The longest line of a made-up key=value firewall log.
    fn fortigate_line() -> Vec<u8> {
        let log = file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
        log.split(|&b| b == b'\n')
            .max_by_key(|l| l.len())
            .unwrap()
            .to_vec()
    }

    /// The matches and trace of one pass, the scan's walker built first.
    fn traced(words: &[String], fold: bool, hay: &[u8]) -> (usize, Trace) {
        let scan = LiteralScan::new(words, fold).unwrap();
        let _ = scan.walker();
        let mut it = scan.find_iter(hay);
        let n = it.fold_on(0, |n, _| n + 1);
        (n, it.trace())
    }

    /// Test 3: the rule walks a dense run, leaves sparse text and missing
    /// sets on Teddy, and switches once a cluster.
    #[test]
    fn the_rule_walks_where_matches_are_dense() {
        let [sshd, _] = heads("own-syslog", "3164/sshd.log", 4096);
        let log = file_bytes("own-syslog", "3164/sshd.log");
        let (n, trace) = traced(&words(&log, 32), false, &sshd);
        assert!(trace.walked * 100 >= n * 95, "{n} matches {trace:?}");
        let [nginx, _] = heads("own-nginx", "access.log", 4096);
        let fortigate = fortigate_line();
        let mut quiet = vec![
            (with_misses(&["Dec", "port", "user"]), false, sshd.clone()),
            (
                vec!["and ".to_owned(), "or ".to_owned()],
                true,
                sshd.clone(),
            ),
        ];
        for n in [17, 32, 64] {
            quiet.push((firewall_words(n), false, nginx.clone()));
            quiet.push((firewall_words(n), false, fortigate.clone()));
        }
        for (words, fold, hay) in quiet {
            let (n, trace) = traced(&words, fold, &hay);
            assert_eq!(
                trace.switches,
                0,
                "{} words {n} matches {trace:?}",
                words.len()
            );
        }
        let clusters = sshd
            .split(|&b| b == b'\n')
            .filter(|l| l.windows(16).any(|w| w == b"example.com sshd"))
            .count();
        let (n, trace) = traced(
            &with_misses(&["mail", "example", "com", "sshd"]),
            false,
            &sshd,
        );
        assert_eq!(trace.switches, clusters, "{n} matches {trace:?}");
    }

    /// Test 5: one pass over the sshd head doesn't pay for the walker, 8
    /// threads searching it again build one between them, and a job dense
    /// throughout builds it on its first pass.
    #[test]
    fn the_walker_waits_until_it_pays() {
        let [hay, _] = heads("own-syslog", "3164/sshd.log", 4096);
        let words = words(&file_bytes("own-syslog", "3164/sshd.log"), 32);
        let scan = LiteralScan::new(&words, false).unwrap();
        let want: Vec<(usize, usize)> =
            scan.find_iter(&hay).map(|m| (m.start(), m.end())).collect();
        assert!(!scan.walker_built());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..1024 {
                        let got: Vec<(usize, usize)> =
                            scan.find_iter(&hay).map(|m| (m.start(), m.end())).collect();
                        assert_eq!(got, want);
                        if scan.walker_built() {
                            break;
                        }
                    }
                });
            }
        });
        assert!(scan.walker_built());
        let mut it = scan.find_iter(&hay);
        assert_eq!(it.fold_on(0, |n, _| n + 1), want.len());
        assert!(it.trace().switches > 0, "{:?}", it.trace());
        let long = hay.repeat(16);
        let scan = LiteralScan::new(&words, false).unwrap();
        let mut it = scan.find_iter(&long);
        assert_eq!(it.fold_on(0, |n, _| n + 1), want.len() * 16);
        assert!(scan.walker_built());
        assert!(it.trace().switches > 0, "{:?}", it.trace());
    }

    /// One dense line ahead of 64 KiB with no match buys no walker: the
    /// text ahead counts only once an eighth of the build is owed.
    #[test]
    fn one_dense_line_buys_no_walker() {
        let words = words(&file_bytes("own-syslog", "3164/sshd.log"), 64);
        let [hay, _] = heads("own-syslog", "3164/sshd.log", 4096);
        let line = hay.split_inclusive(|&b| b == b'\n').next().unwrap();
        let text = [line, &vec![b'~'; 64 * 1024]].concat();
        let scan = LiteralScan::new(&words, false).unwrap();
        let mut it = scan.find_iter(&text);
        let _ = it.fold_on(0, |n, _| n + 1);
        assert!(!scan.walker_built());
    }

    /// Hostile sets search as aho-corasick does and never panic: a walker
    /// past its budget or past Teddy's 64 patterns is never built, and 64
    /// literals sharing a 4 KiB prefix price their walker past what a 64 KiB
    /// job saves.
    #[test]
    fn hostile_sets_buy_no_walker_they_cannot_afford() {
        let prefix = "p".repeat(4096);
        let shared: Vec<String> = (0..64).map(|i| format!("{prefix}{i:02}")).collect();
        let chain: Vec<String> = (1..=40).map(|n| "a".repeat(n)).collect();
        let many: Vec<String> = (0..5000).map(|i| format!("w{i}x")).collect();
        let cases: [(&str, Vec<String>); 8] = [
            ("2", vec!["ab".into(), "cd".into()]),
            (
                "64 one byte",
                (0..64u8)
                    .map(|b| char::from(b'!' + b).to_string())
                    .collect(),
            ),
            ("64", (0..64).map(|i| format!("k{i:02}")).collect()),
            ("65", (0..65).map(|i| format!("k{i:02}")).collect()),
            ("5000", many),
            ("shared 4 KiB prefix", shared),
            ("prefix chain", chain),
            ("twice", vec!["dup".into(), "dup".into(), "other".into()]),
        ];
        for (name, set) in cases {
            let mut text = Vec::new();
            for w in set.iter().cycle().take(4096) {
                text.extend_from_slice(w.as_bytes());
                text.push(b' ');
                if text.len() >= 64 * 1024 {
                    break;
                }
            }
            let ac = AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostFirst)
                .build(&set)
                .unwrap();
            let spans = |it: &mut dyn Iterator<Item = Match>| -> Vec<(usize, usize)> {
                it.map(|m| (m.start(), m.end())).collect()
            };
            let want = spans(&mut ac.find_iter(&text));
            let Some(scan) = LiteralScan::new(&set, false) else {
                continue;
            };
            assert_eq!(spans(&mut scan.find_iter(&text)), want, "{name}");
            if matches!(name, "65" | "5000" | "shared 4 KiB prefix") {
                assert!(!scan.walker_built(), "{name}");
            }
        }
    }

    /// Test 6: three matches close together then a long gap fill once, and
    /// the failed trial doubles the fill the iterator needs, so it doesn't
    /// try again. On the key=value firewall log's own words a line at a
    /// time, no iterator fails more than once.
    #[test]
    fn a_failed_trial_is_not_repeated() {
        let mut set: Vec<String> = ["aaa", "bbb", "ccc"].map(str::to_owned).into();
        set.extend((0..14).map(|i| format!("q{i}z")));
        let hay = [&[b'~'; 60][..], b"aaa bbb ccc"].concat().repeat(20);
        let (n, trace) = traced(&set, false, &hay);
        assert_eq!(n, 60);
        assert_eq!((trace.switches, trace.failed), (1, 1), "{trace:?}");
        let log = file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
        for n in [17, 32, 64] {
            let words = words(&log, n);
            let scan = LiteralScan::new(&words, false).unwrap();
            let _ = scan.walker();
            for line in log.split(|&b| b == b'\n') {
                let mut it = scan.find_iter(line);
                let _ = it.fold_on(0, |n, _| n + 1);
                assert!(it.trace().failed <= 1, "{n} words {:?}", it.trace());
            }
        }
    }

    /// 64 literals of `len` bytes over the letters and digits, none a prefix
    /// of another.
    fn long_literals(len: usize) -> Vec<String> {
        const SYMBOLS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut state = 0x9e37_79b9_u32;
        (0..64)
            .map(|i| {
                let mut l = format!("{i:02}");
                while l.len() < len {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    let at = usize::try_from(state).unwrap() % SYMBOLS.len();
                    l.push(char::from(SYMBOLS[at]));
                }
                l
            })
            .collect()
    }

    /// Test 8: a walker's table is near [`dfa_estimate`], a set past
    /// [`DFA_BYTES`] stays on Teddy, and only a Teddy of more than 16 patterns
    /// walks, a folded literal counting once a case.
    #[test]
    fn the_walk_keeps_inside_its_budget() {
        let log = file_bytes("own-syslog", "3164/sshd.log");
        let folded = ["password", "secret", "authorization"].map(str::to_owned);
        let mut sets = vec![(folded.to_vec(), true), (firewall_words(64), false)];
        sets.extend([17, 32, 64].map(|n| (words(&log, n), false)));
        sets.push((long_literals(16), false));
        // Estimated at the budget to the byte, so the table's extra states and matches pass it.
        let full: Vec<String> = ('@'..='_')
            .zip(std::iter::repeat_n(512, 31).chain([511]))
            .map(|(first, len)| format!("{first}{}", "x".repeat(len - 1)))
            .collect();
        assert_eq!(dfa_estimate(&full, false), DFA_BYTES);
        let scan = LiteralScan::new(&full, false).unwrap();
        assert!(scan.walker().is_none(), "a table past the budget");
        for (set, fold) in &sets {
            let scan = LiteralScan::new(set, *fold).unwrap();
            let used = scan.walker().unwrap().memory_usage();
            let estimate = dfa_estimate(set, *fold);
            let near = estimate..estimate + estimate / 4 + 8 * 1024;
            assert!(
                near.contains(&used),
                "{} words: {used}, {near:?}",
                set.len()
            );
        }
        let hostile = long_literals(4096);
        assert!(dfa_estimate(&hostile, false) > 16 * DFA_BYTES);
        assert!(
            LiteralScan::new(&hostile, false)
                .unwrap()
                .walker()
                .is_none()
        );
        let and_or = ["and ", "or "].map(str::to_owned);
        assert!(LiteralScan::new(&and_or, true).unwrap().walker().is_none());
        for (n, walks) in [(8, false), (16, false), (17, true)] {
            let scan = LiteralScan::new(&words(&log, n), false).unwrap();
            assert_eq!(scan.walker().is_some(), walks, "{n} words");
        }
    }

    /// Test 7: a set with an empty literal steps past an empty match where
    /// the last one ended, as aho-corasick's iterator does.
    #[test]
    fn empty_literals_step_past_their_match() {
        let mut words: Vec<String> = (0..12).map(|i| format!("w{i}x")).collect();
        words.push(String::new());
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(&words)
            .unwrap();
        let scan = LiteralScan::new(&words, false).unwrap();
        for hay in [&b""[..], b"w1x", b"w1xw2x", b"a w3x  w11x b", b"w1"] {
            let want = listed(ac.find_iter(hay));
            assert_eq!(listed(scan.find_iter(hay)), want, "{hay:?}");
            let mut it = scan.find_iter(hay);
            let by_next: Found = std::iter::from_fn(|| it.next()).map(triple).collect();
            assert_eq!(by_next, want, "{hay:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// 14. A plain word list skips the regex parser
// ---------------------------------------------------------------------------

mod word_list {
    use proptest::prelude::*;

    use super::{StrMatcher, StrMatcherBuilder};
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, words};
    use crate::sub::strmatch::strmatch::classify::{Options, WORDS_OFF, word_list_taken};
    use crate::sub::strmatch::strmatch::plan::Plan;
    use crate::sub::strmatch::strmatch::{Dialect, Tier};

    /// `pattern` built by `builder` on the parse route alone.
    fn parsed(builder: &StrMatcherBuilder, pattern: &str) -> Option<StrMatcher> {
        WORDS_OFF.with(|off| off.set(true));
        let built = builder.build(pattern);
        WORDS_OFF.with(|off| off.set(false));
        built.ok()
    }

    fn literals(m: &StrMatcher) -> Option<Vec<Vec<u8>>> {
        match &m.plan {
            Plan::LiteralOnly { literals, .. } => {
                Some(literals.iter().map(|l| l.to_vec()).collect())
            }
            _ => None,
        }
    }

    /// Whether the fast route built `pattern`, and every difference between
    /// it and the parse route on `hays`.
    fn differences(builder: &StrMatcherBuilder, pattern: &str, hays: &[&[u8]]) -> Vec<String> {
        let (fast, slow) = (builder.build(pattern).ok(), parsed(builder, pattern));
        let (Some(fast), Some(slow)) = (fast, slow) else {
            return vec![format!("{pattern:?}: one route refused")];
        };
        let mut out = Vec::new();
        let mut differ = |what: &str, same: bool| {
            if !same {
                out.push(format!("{pattern:?}: {what}"));
            }
        };
        differ("tier", fast.tier() == slow.tier());
        differ("reason", fast.reason() == slow.reason());
        differ("hint", fast.hint() == slow.hint());
        differ("non_empty", fast.never_empty() == slow.never_empty());
        differ("boundary_safe", fast.boundary_safe == slow.boundary_safe);
        differ("java_empty", fast.java_empty == slow.java_empty);
        differ(
            "groups",
            fast.group_count == slow.group_count && fast.slot_count == slow.slot_count,
        );
        differ("literals", literals(&fast) == literals(&slow));
        for hay in hays {
            let spans = |m: &StrMatcher| -> Vec<(usize, usize)> {
                m.find_iter(hay).map(|f| (f.start, f.end)).collect()
            };
            differ("find_iter", spans(&fast) == spans(&slow));
        }
        out
    }

    fn heads() -> Vec<Vec<u8>> {
        [
            ("own-syslog", "3164/sshd.log"),
            ("own-nginx", "access.log"),
            ("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log"),
        ]
        .iter()
        .map(|(source, path)| {
            let log = file_bytes(source, path);
            log[..log.len().min(16 * 1024)].to_vec()
        })
        .collect()
    }

    /// Every word list of the corpus logs, and hostile ones, classifies and
    /// matches the same on both routes, under every dialect.
    #[test]
    fn the_fast_route_matches_the_parse_route() {
        let heads = heads();
        let hays: Vec<&[u8]> = heads.iter().map(Vec::as_slice).collect();
        let mut lists: Vec<String> = Vec::new();
        for (source, path) in [
            ("own-syslog", "3164/sshd.log"),
            ("own-nginx", "access.log"),
            ("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log"),
        ] {
            let log = file_bytes(source, path);
            for n in [2, 17, 32, 64, 65, 256] {
                lists.push(words(&log, n).join("|"));
            }
        }
        lists.extend([
            "ab|cd".into(),
            "a|bc".into(),
            "a|b|cd".into(),
            "cd|a|b".into(),
            "a|cd|b|e|fg".into(),
            format!(
                "{}|cd",
                ('a'..='q').map(String::from).collect::<Vec<_>>().join("|")
            ),
            "dup|dup|other".into(),
            "a|aa|aaa|aaaa".into(),
            "user=root|uid=0|GET /|<script>|a&b|x~y|50%|'q'|\"q\"|k:v,w;z@h!".into(),
            (0..3000)
                .map(|i| format!("w{i}x"))
                .collect::<Vec<_>>()
                .join("|"),
            (0..64)
                .map(|i| format!("{}{i:02}", "p".repeat(4096)))
                .collect::<Vec<_>>()
                .join("|"),
        ]);
        let builders = [
            StrMatcher::builder(),
            StrMatcher::builder().dialect(Dialect::Java),
            StrMatcher::builder().dialect(Dialect::JavaScript),
        ];
        for builder in &builders {
            for list in &lists {
                let diffs = differences(builder, list, &hays);
                assert!(diffs.is_empty(), "{diffs:?}");
            }
        }
    }

    /// Patterns the fast route has to leave to the parser.
    #[test]
    fn anything_else_takes_the_parse_route() {
        let off = |builder: &StrMatcherBuilder, pattern: &str| {
            let fast = builder.build(pattern);
            let slow = parsed(builder, pattern);
            match (fast, slow) {
                (Ok(f), Some(s)) => f.tier() == s.tier() && f.reason() == s.reason(),
                (Err(_), None) => true,
                _ => false,
            }
        };
        let plain = StrMatcher::builder();
        for pattern in [
            "a.c|def",
            "abc|d+",
            "abc|(def)",
            "abc||def",
            "|abc|def",
            "abc|def|",
            "abc|d\\ef",
            "^abc|def",
            "abc|def$",
            "abc|d[e]f",
            "abc|d#f",
            "abc|d\u{e9}f",
            "a|b|c",
            "abc",
            "abc|d?f",
            "abc|d*f",
            "abc|d{2}f",
            "(?i)abc|def",
        ] {
            assert!(off(&plain, pattern), "{pattern:?}");
            let p = word_list_taken(pattern, Options::default());
            assert!(!p, "{pattern:?} took the fast route");
        }
        for builder in [
            StrMatcher::builder().ascii_case_insensitive(true),
            StrMatcher::builder().ascii_classes(true),
            StrMatcher::builder().dialect(Dialect::Pcre),
            StrMatcher::builder().dialect(Dialect::Python),
        ] {
            assert!(off(&builder, "abc|def"));
        }
        let taken = word_list_taken("abc|def", Options::default());
        assert!(taken);
        assert_eq!(plain.build("abc|def").unwrap().tier(), Tier::LiteralSet);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Allow-list strings, `|` included, classify and match the same on
        /// both routes, wherever both build.
        #[test]
        fn allow_list_strings_agree(
            pattern in "[a-zA-Z0-9_:/=,;@%'\"<>!&~ |-]{1,40}",
            hay in "[a-zA-Z0-9_:/=,;@%'\"<>!&~ -]{0,200}",
        ) {
            let builder = StrMatcher::builder();
            if builder.build(&pattern).is_ok() || parsed(&builder, &pattern).is_some() {
                let diffs = differences(&builder, &pattern, &[hay.as_bytes()]);
                prop_assert!(diffs.is_empty(), "{:?}", diffs);
            }
        }
    }
}

/// The regex tier's rung above its floor, the dense DFA where meta would
/// build one and else the lazy DFA, bought through `Payback` once the bytes
/// searched repay its build.
mod dense_upgrade {
    use super::line_end_cut::{corpus_lines, dialects, fixture};
    use super::*;
    use crate::sub::strmatch::shared_tests::corpus::file_bytes;
    use crate::sub::strmatch::strmatch::cached::CachedRegex;
    use crate::sub::strmatch::strmatch::dense::{BUILT_DENSE, HOLD, Upgrade};

    const KV: &str = r"([^=]+)=([^;]+)(;|$)";

    fn regex(m: &StrMatcher) -> &CachedRegex {
        let Plan::Meta(regex) = &m.plan else {
            panic!("{} isn't on the Regex tier", m.tier());
        };
        regex
    }

    /// The rung above the floor.
    fn rung(r: &CachedRegex) -> &Upgrade<CachedRegex> {
        r.upgrade()
            .expect("a regex on the floor has a rung above it")
    }

    /// Whether the rung this thread built last is the dense DFA.
    fn built_dense() -> Option<bool> {
        BUILT_DENSE.with(std::cell::Cell::take)
    }

    fn spans(m: &StrMatcher, hay: &[u8]) -> (Vec<Match>, Vec<Vec<Option<Match>>>, bool) {
        let found = m.find_iter(hay).collect();
        let groups = m
            .captures_iter(hay)
            .map(|c| (0..c.group_len()).map(|i| c.get(i)).collect())
            .collect();
        (found, groups, m.is_match(hay))
    }

    /// The firewall log's longest line, which ends in `\n`.
    fn firewall_line() -> Vec<u8> {
        let log = file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
        let mut line = log
            .split(|&b| b == b'\n')
            .max_by_key(|l| l.len())
            .unwrap()
            .to_vec();
        line.push(b'\n');
        line
    }

    fn pcre(pattern: &str) -> StrMatcher {
        StrMatcher::builder()
            .dialect(Dialect::Pcre)
            .build(pattern)
            .unwrap()
    }

    /// Every fixture pattern on the regex tier starts on the floor, and finds
    /// the same spans, groups and answer on the rung above, forced with the
    /// purchase held, over the fixture's haystacks, real log lines, invalid
    /// UTF-8, line ends and the empty haystack. The rung is one build, with
    /// nothing above it.
    #[test]
    fn the_rung_finds_what_the_floor_finds() {
        let mut hays: Vec<Vec<u8>> = corpus_lines().into_iter().map(String::into_bytes).collect();
        hays.extend([
            Vec::new(),
            b"a=\xff\xfe;b=\xc3".to_vec(),
            b"\x80key=value\n".to_vec(),
            b"\n".to_vec(),
            b"k=v\r\n".to_vec(),
        ]);
        let (mut on_lazy, mut on_dense) = (0_usize, 0_usize);
        HOLD.with(|on| on.set(true));
        for (dialect, text) in dialects() {
            let (patterns, fixture_hays) = fixture(text);
            let builder = StrMatcher::builder().dialect(dialect);
            for pattern in &patterns {
                let Ok(m) = builder.build(pattern) else {
                    continue;
                };
                let Plan::Meta(regex) = &m.plan else { continue };
                let all: Vec<&[u8]> = fixture_hays
                    .iter()
                    .map(String::as_bytes)
                    .chain(hays.iter().map(Vec::as_slice))
                    .collect();
                let floor: Vec<_> = all.iter().map(|hay| spans(&m, hay)).collect();
                let up = rung(regex);
                assert!(up.get().is_none(), "{dialect:?} {pattern:?} bought early");
                let Some(built) = up.force() else {
                    continue;
                };
                assert!(built.upgrade().is_none(), "{dialect:?} {pattern:?}");
                let dense = built_dense() == Some(true);
                *if dense { &mut on_dense } else { &mut on_lazy } += 1;
                for (hay, floor) in all.iter().zip(&floor) {
                    assert_eq!(
                        &spans(&m, hay),
                        floor,
                        "{dialect:?} {pattern:?} on the {} rung, on {:?}",
                        if dense { "dense" } else { "lazy" },
                        String::from_utf8_lossy(hay)
                    );
                }
            }
        }
        HOLD.with(|on| on.set(false));
        println!("{on_lazy} patterns on the lazy rung, {on_dense} on the dense one");
        assert!(on_lazy >= 20, "{on_lazy} patterns on the lazy rung");
        assert!(on_dense >= 80, "{on_dense} patterns on the dense rung");
    }

    /// The kv pattern answers its first firewall lines on the floor and buys
    /// its dense DFA within tens of them, after which every search runs on it.
    #[test]
    fn the_kv_regex_buys_its_dense_dfa_once_it_pays() {
        let line = firewall_line();
        let m = pcre(KV);
        let up = rung(regex(&m));
        let cost = up.terms().cost;
        assert!(
            (1_600_000..=2_400_000).contains(&cost),
            "the rung costs {cost}, the dense build about 2M"
        );
        let want = m.find_iter(&line).count();
        let first = m.find(&line);
        let value = m.captures(&line).and_then(|c| c.get(2));
        assert!(up.get().is_none(), "one line bought the rung");
        let mut lines = 0;
        while up.get().is_none() {
            assert_eq!(m.find_iter(&line).count(), want);
            assert_eq!(m.find(&line), first);
            assert_eq!(m.captures(&line).and_then(|c| c.get(2)), value);
            lines += 1;
            assert!(lines < 100, "not bought after {lines} lines");
        }
        assert!(lines >= 5, "bought after {lines} lines");
        assert_eq!(built_dense(), Some(true));
        assert!(up.get().and_then(CachedRegex::upgrade).is_none());
        let bought: *const _ = up.get().unwrap();
        for _ in 0..lines {
            assert_eq!(m.find_iter(&line).count(), want);
            assert_eq!(m.find(&line), first);
        }
        assert!(std::ptr::eq(up.get().unwrap(), bought), "bought twice");
    }

    /// A search counts towards the rung only the bytes it read, so early
    /// matches in a large haystack buy nothing, and misses still do.
    #[test]
    fn an_early_match_in_a_large_haystack_buys_nothing() {
        let mut hay = b"a=1;".to_vec();
        hay.resize(64 * 1024, b'x');
        let m = pcre(KV);
        let r = regex(&m);
        for _ in 0..100 {
            assert_eq!(
                r.search(&regex_automata::Input::new(&hay)).map(|f| f.end()),
                Some(4)
            );
        }
        assert!(rung(r).get().is_none(), "bought on early matches");
        // A `Plan` find counts the whole haystack before it searches, so its early matches buy.
        let m = pcre(KV);
        for _ in 0..100 {
            assert_eq!(m.find(&hay).map(|f| f.end), Some(4));
        }
        assert!(rung(regex(&m)).get().is_some());
        let miss = vec![b'x'; 64 * 1024];
        let searches: [fn(&StrMatcher, &[u8]) -> bool; 3] = [
            |m: &StrMatcher, h: &[u8]| m.find(h).is_some(),
            |m: &StrMatcher, h: &[u8]| regex(m).search(&regex_automata::Input::new(h)).is_some(),
            |m: &StrMatcher, h: &[u8]| regex(m).is_match(h),
        ];
        for search in searches {
            let m = pcre(KV);
            assert!(!search(&m, &miss));
            assert!(rung(regex(&m)).get().is_some(), "a miss didn't count");
        }
    }

    /// A miss counts at the floor's cost of a miss, so misses buy the rung
    /// in fewer lines than matches of the same length.
    #[test]
    fn misses_buy_the_rung_sooner_than_matches() {
        let line = firewall_line();
        let miss = vec![b'x'; line.len()];
        let lines_to_buy = |hay: &[u8]| {
            let m = pcre(KV);
            let r = regex(&m);
            let mut lines = 0;
            while rung(r).get().is_none() {
                let _ = r.search(&regex_automata::Input::new(hay));
                lines += 1;
                assert!(lines < 1_000, "not bought after {lines} lines");
            }
            lines
        };
        let (missing, matching) = (lines_to_buy(&miss), lines_to_buy(&line));
        assert!(
            missing * 2 < matching,
            "{missing} misses, {matching} matches"
        );
    }

    /// A search that found the rung unbuilt, settling after another thread
    /// built it, leaves the bought rung to be picked.
    #[test]
    fn a_late_settle_keeps_the_bought_regex() {
        let m = pcre(KV);
        let r = regex(&m);
        let line = b"a=1;b=2;c=3";
        let first = m.find(line);
        assert!(rung(r).force().is_some());
        assert!(std::ptr::eq(r.settle_pick(None), r));
        assert!(
            !std::ptr::eq(r.engine(b""), r),
            "the bought regex is picked"
        );
        assert_eq!(m.find(line), first);
        assert_eq!(m.find_iter(line).count(), 3);
    }

    /// A pattern whose NFA is past meta's dense state limit buys its lazy
    /// DFA, whether its syntax tree shows it or only its NFA count does, and
    /// a small one buys its dense DFA.
    #[test]
    fn the_rung_is_dense_only_where_meta_would_build_it() {
        for (pattern, dense) in [
            (r"\w{50}\b", false),
            (
                r"(?:key|token|secret)\s*[:=]\s*([A-Za-z0-9_\-]{16,64})",
                false,
            ),
            (r"[a-z]+@[a-z]+\b\.com", true),
            (KV, true),
            (r"\p{L}+=\p{N}+\b", false),
            (r"\b\p{L}+", false),
        ] {
            let m = pcre(pattern);
            built_dense();
            assert!(rung(regex(&m)).force().is_some(), "{pattern}");
            assert_eq!(built_dense(), Some(dense), "{pattern}");
        }
    }

    /// Eight threads searching one matcher past its price buy the rung once,
    /// and each finds the same matches throughout.
    #[test]
    fn eight_threads_buy_the_rung_once() {
        let m = pcre(KV);
        let hay = b"a=1;b=2;c=3;dd=44;eee=555;".repeat(64);
        let want = m.find_iter(&hay).count();
        let up = rung(regex(&m));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..400 {
                        assert_eq!(m.find_iter(&hay).count(), want);
                    }
                });
            }
        });
        let bought = up.get().expect("the rung is bought");
        assert!(bought.upgrade().is_none());
        assert!(!std::ptr::eq(regex(&m).engine(b""), regex(&m)));
        assert_eq!(m.find_iter(&hay).count(), want);
    }
}

mod verified_reads {
    use super::*;

    #[test]
    fn line_end_find_within_keeps_the_span_match() {
        let le = StrMatcher::builder()
            .java_line_end(true)
            .build("a+|b$")
            .unwrap();
        assert_eq!(
            le.find_within(b"aaa", 0, 2),
            StrMatcher::new("a+|b$").unwrap().find_within(b"aaa", 0, 2)
        );
    }

    #[test]
    fn line_end_find_within_reads_a_final_terminator_in_view() {
        use Dialect::{Java, Python};

        let le = StrMatcher::builder()
            .java_line_end(true)
            .build("a+|b$")
            .unwrap();
        let span = |from, to| le.find_within(b"aaa\n", from, to).map(|m| (m.start, m.end));
        assert_eq!(span(0, 2), Some((0, 2)));
        assert_eq!(span(0, 3), Some((0, 3)));
        assert_eq!(span(1, 3), Some((1, 3)));

        for (dialect, pattern, hay, to, want) in [
            (Python, "[a-z]+$", "abc\n", 3, Some((0, 3))),
            (Python, "[^ ]+$", "abc\n", 3, Some((0, 3))),
            (Python, r"(?:abc\n|bc)$", "abc\n", 3, Some((1, 3))),
            (Python, r"a$|b\Z", "b\n", 1, None),
            (Python, "(?m)a$", "a\na\n", 3, Some((0, 1))),
            (Java, "[a-z]+$", "ab\r\n", 3, Some((0, 2))),
            (Java, r"a\r|b$", "a\r\n", 2, Some((0, 2))),
            (Java, r"a$|b\z", "a\n", 1, Some((0, 1))),
            (Java, r"a$|b\z", "b\n", 1, None),
            (Java, r"(?:abc\r\n|bc)$", "abc\r\n", 4, Some((1, 3))),
        ] {
            let m = StrMatcher::builder()
                .dialect(dialect)
                .build(pattern)
                .unwrap();
            let got = m
                .find_within(hay.as_bytes(), 0, to)
                .map(|m| (m.start, m.end));
            assert_eq!(got, want, "{dialect:?} {pattern:?} on {hay:?} to {to}");
        }
    }

    /// A bounded search finds what the pattern does with a lookahead for the text past the bound,
    /// which the backtracking tier runs.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn a_bounded_search_reads_the_end_as_a_lookahead_past_the_bound_does() {
        let build = |dialect: Dialect, p: &str| {
            let matcher = StrMatcher::builder().dialect(dialect);
            matcher.backtracking(true).build(p).unwrap()
        };
        let check = |dialect, flags: &str, body: &str, hays: &[&str]| {
            let m = build(dialect, &format!("{flags}{body}"));
            assert_ne!(m.tier(), Tier::Backtracking, "{body}");
            let mut found = 0;
            for hay in hays {
                for to in 0..=hay.len() {
                    let left = hay.len() - to;
                    let past = format!(r"{flags}(?:{body})(?=[\s\S]{{{left}}})");
                    let want = build(dialect, &past).find(hay.as_bytes());
                    let got = m.find_within(hay.as_bytes(), 0, to);
                    assert_eq!(got, want, "{flags}{body} {hay:?} to {to}");
                    found += usize::from(got.is_some());
                }
            }
            found
        };
        // The bound may split `\r\n`, and both branches may start in one place.
        for body in [
            r"a\r|a$",
            r"a$|a\r",
            r"ab$|a|x\z",
            r"a\r\n|a\r|a$",
            "[a-z]*$",
        ] {
            let hays = ["a\r\n", "ab\r\n", "ab\n", "xa\r\n", "xab\r\n", "a"];
            check(Dialect::Java, "", body, &hays);
        }
        let mut found = 0;
        for (flags, body) in [
            ("", "[a-z]+$"),
            ("", r"(?:abc\n|bc)$"),
            ("", r"[a-z]+\n?$"),
            ("", r"[a-z\n]+$"),
            ("", r"[a-z\n]+?$"),
            ("", "[^ ]+$"),
            ("", r"a$|b\Z"),
            ("", r"\Abc?$"),
            ("", "^abc$"),
            ("(?m)", "[a-z]+$"),
            ("(?m)", "a$"),
            ("", r"b$|\n"),
            ("", r"c$|bc\n"),
            ("", "(?:b$|a)"),
            ("", "abc$"),
            ("", "[a-z]*$"),
        ] {
            let hays = ["abc\n", "b\n", "a b\n", "x\nb\n", "abc", "\n", "ab\nab\n"];
            found += check(Dialect::Python, flags, body, &hays);
        }
        assert_eq!(found, 135, "as many as CPython finds");
    }

    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn js_backreference_after_a_later_quantifier_builds() {
        for p in [r"(a)b*\1", r"(a)x?\1", r"(a)b{0,2}\1"] {
            assert!(
                StrMatcher::builder()
                    .dialect(Dialect::JavaScript)
                    .backtracking(true)
                    .build(p)
                    .is_ok(),
                "{p}"
            );
        }
    }

    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[test]
    fn python_reads_two_leading_flag_groups() {
        let python = |p: &str| {
            StrMatcher::builder()
                .dialect(Dialect::Python)
                .backtracking(true)
                .build(p)
        };
        assert!(python("(?s)(?i)a").is_ok());
        assert!(python("a(?i)b").is_err());
    }

    #[cfg(feature = "glob")]
    #[test]
    fn a_star_before_braces_keeps_the_leading_dot_rule() {
        let g = GlobMatcher::builder()
            .literal_separator(true)
            .literal_leading_dot(true)
            .build("*{?,a}")
            .unwrap();
        assert!(!g.is_match(b"."));
        assert!(!g.is_match(b".a"));
        assert!(g.is_match(b"a"));
        assert!(g.is_match(b"xa"));
        assert!(g.is_match(b"ab"));
    }
}

#[test]
fn an_explicit_flag_wins_whichever_side_of_dialect_it_is_set() {
    let count = |b: StrMatcherBuilder| b.build("x*").unwrap().find_iter(b"abxd").count();
    // Python's iteration rule gives (3, 3) after the x, the default rule skips it.
    assert_eq!(count(StrMatcher::builder().dialect(Dialect::Python)), 5);
    for explicit in [true, false] {
        let after = StrMatcher::builder()
            .dialect(Dialect::Python)
            .java_empty_matches(explicit);
        let before = StrMatcher::builder()
            .java_empty_matches(explicit)
            .dialect(Dialect::Python);
        assert_eq!(count(after), count(before.clone()));
        assert_eq!(count(before), if explicit { 5 } else { 4 });
    }
}

#[test]
fn captures_at_reads_the_bytes_before_its_start() {
    let word = StrMatcher::new(r"\b(b)").unwrap();
    let at = word.captures_at(b"ab b", 1).unwrap();
    assert_eq!(at.get(1).map(|m| (m.start, m.end)), Some((3, 4)));
    assert!(
        StrMatcher::new("^a")
            .unwrap()
            .captures_at(b"aa", 1)
            .is_none()
    );
    // An empty match may stand at the end, and nothing starts past it.
    for pattern in ["a*", "a", "a+$"] {
        for dialect in [Dialect::Rust, Dialect::Java] {
            let m = StrMatcher::builder()
                .dialect(dialect)
                .build(pattern)
                .unwrap();
            for (from, want) in [
                (1, usize::from(pattern == "a*")),
                (2, 0),
                (3, 0),
                (usize::MAX, 0),
            ] {
                let label = format!("{dialect:?} {pattern} from {from}");
                assert_eq!(
                    m.try_captures_iter_at(b"x", from).unwrap().len(),
                    want,
                    "{label}"
                );
                assert_eq!(
                    m.try_captures_iter_at_str("x", from).unwrap().len(),
                    want,
                    "{label}"
                );
                assert_eq!(
                    usize::from(m.captures_at(b"x", from).is_some()),
                    want,
                    "{label}"
                );
                assert_eq!(
                    usize::from(m.try_find_from(b"x", from).unwrap().is_some()),
                    want,
                    "{label}"
                );
            }
        }
    }
    let all = word.try_captures_iter_at(b"b b b", 1).unwrap();
    let starts: Vec<usize> = all
        .iter()
        .filter_map(|c| c.get(0))
        .map(|m| m.start)
        .collect();
    assert_eq!(starts, vec![2, 4]);
    let multi = StrMatcher::new("a+").unwrap();
    let found = multi.try_captures_at_str("\u{e9}aa a", 2).unwrap().unwrap();
    assert_eq!(found.get(0).map(|m| (m.start, m.end)), Some((2, 4)));
    assert_eq!(
        multi
            .try_captures_iter_at_str("\u{e9}aa a", 2)
            .unwrap()
            .len(),
        2
    );
}

/// The matches `captures_iter_at` finds from `from`, as spans of group 0.
fn spans_from(m: &StrMatcher, hay: &[u8], from: usize) -> Vec<(usize, usize)> {
    m.try_captures_iter_at(hay, from)
        .unwrap()
        .iter()
        .filter_map(|c| c.get(0))
        .map(|g| (g.start, g.end))
        .collect()
}

#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
#[test]
fn captures_iter_at_finds_the_match_a_leftmost_one_overlaps_on_the_backtracking_tier() {
    use crate::sub::strmatch::strmatch::plan::Plan;
    let m = StrMatcher::builder()
        .backtracking(true)
        .build(r"(a+)(?=b)")
        .unwrap();
    assert!(matches!(m.plan, Plan::Backtrack(_)));
    let hay = b"aaab aab";
    assert_eq!(spans_from(&m, hay, 0), vec![(0, 3), (5, 7)]);
    assert_eq!(spans_from(&m, hay, 1), vec![(1, 3), (5, 7)]);
    assert_eq!(spans_from(&m, hay, 3), vec![(5, 7)]);
    // Empty matches follow the regex crate: none is taken at the last match's end.
    let empty = StrMatcher::builder()
        .backtracking(true)
        .build(r"(x*)(?=y|$)")
        .unwrap();
    assert_eq!(spans_from(&empty, b"xxy", 0), vec![(0, 2), (3, 3)]);
    assert_eq!(spans_from(&empty, b"xxy", 1), vec![(1, 2), (3, 3)]);
    assert_eq!(spans_from(&empty, b"xxy", 3), vec![(3, 3)]);
}

#[test]
fn captures_iter_at_finds_the_match_a_leftmost_one_overlaps_on_the_java_end_literals() {
    use crate::sub::strmatch::strmatch::plan::{JavaEnd, Plan};
    let m = StrMatcher::builder()
        .dialect(Dialect::Java)
        .build(r"(aa)$")
        .unwrap();
    assert!(matches!(
        &m.plan,
        Plan::LineEnd(le) if matches!(le.java, JavaEnd::Literals { .. })
    ));
    for hay in [&b"aaa\n"[..], b"aaa"] {
        assert_eq!(spans_from(&m, hay, 0).len(), 1, "{hay:?}");
        assert_eq!(spans_from(&m, hay, 1), vec![(1, 3)], "{hay:?}");
        assert_eq!(
            m.captures_at(hay, 1)
                .and_then(|c| c.get(0))
                .map(|g| (g.start, g.end)),
            Some((1, 3))
        );
    }
}

#[test]
fn captures_iter_at_starts_at_its_start_on_the_literal_tiers() {
    let pair = StrMatcher::new("(a)|(b)").unwrap();
    let starts = |from| -> Vec<usize> {
        pair.try_captures_iter_at(b"Stack trace:", from)
            .unwrap()
            .iter()
            .filter_map(|c| c.get(0))
            .map(|m| m.start)
            .collect()
    };
    assert_eq!(starts(0), vec![2, 8]);
    assert_eq!(starts(3), vec![8]);
    assert_eq!(starts(9), Vec::<usize>::new());
}

/// Each row is what `CPython`'s `search`, `match` and `fullmatch` gave from one
/// start position, `[-1, -1]` for a group that took no part.
#[cfg(feature = "backtracking")]
#[test]
fn a_held_search_finds_what_cpython_does() {
    #[derive(serde::Deserialize)]
    struct Row {
        pattern: String,
        text: String,
        from: usize,
        search: Option<Vec<(isize, isize)>>,
        #[serde(rename = "match")]
        start: Option<Vec<(isize, isize)>>,
        fullmatch: Option<Vec<(isize, isize)>>,
    }
    let rows = include_str!("../../../../../../tests/fixtures/held/python.jsonl");
    let mut wrong: Vec<String> = Vec::new();
    for line in rows.lines() {
        let row: Row = serde_json::from_str(line).unwrap();
        let m = StrMatcher::builder()
            .dialect(Dialect::Python)
            .backtracking(true)
            .build(&row.pattern)
            .unwrap();
        for (hold, want) in [
            (Hold::Anywhere, &row.search),
            (Hold::Start, &row.start),
            (Hold::Whole, &row.fullmatch),
        ] {
            let mut spans = vec![None; m.group_len()];
            let found = m
                .try_spans_at(row.text.as_bytes(), row.from, hold, &mut spans)
                .unwrap();
            let got = found.then(|| -> Vec<(isize, isize)> {
                let index = |at: usize| isize::try_from(at).unwrap();
                spans
                    .iter()
                    .map(|s| s.map_or((-1, -1), |s| (index(s.start), index(s.end))))
                    .collect()
            });
            if got != *want {
                wrong.push(format!("{line} {hold:?} got {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Folded literals, the dialects whose `$` or flags need care, and more groups
/// than the inline slots hold.
#[cfg(feature = "backtracking")]
#[test]
fn a_held_search_reads_each_plan_and_dialect() {
    let rust = StrMatcher::builder;
    let java = || rust().dialect(Dialect::Java);
    let js = || rust().dialect(Dialect::JavaScript).backtracking(true);
    let pcre = || rust().dialect(Dialect::Pcre).backtracking(true);
    for (builder, pattern, hay, from, start, whole) in [
        (
            rust().ascii_case_insensitive(true),
            "ab|abc",
            "xABC",
            1,
            Some(3),
            true,
        ),
        (rust(), "GET|POST", "GET /a", 0, Some(3), false),
        (rust(), "[ab]|", "xa", 0, Some(0), false),
        // A run and what follows it share a character past ASCII.
        (
            rust(),
            r"^(\S+?(\x{e9}))",
            "\u{e9}\u{e9}\u{e9}",
            0,
            Some(4),
            true,
        ),
        (rust(), "(?x) a | ab # end", "ab", 0, Some(1), true),
        (rust(), "^ab", "xab", 1, None, false),
        (rust(), "[a-z]+$", "xab", 1, Some(3), true),
        (rust(), "^[a-z][0-9]", "a1b", 0, Some(2), false),
        (
            rust().backtracking(true),
            "(?x) a(?=b) | ab # end",
            "ab",
            0,
            Some(1),
            true,
        ),
        (java(), "a$", "a\r\n", 0, Some(1), false),
        (java(), "(?i)ab|b", "xAB", 2, Some(3), true),
        (js(), "/^b$/m", "a\nb", 2, Some(3), true),
        (js(), "/a|a(?=b)b/", "ab", 0, Some(1), true),
        (pcre(), "a$|a\\n", "a\n", 0, Some(1), true),
    ] {
        let m = builder.build(pattern).unwrap();
        let mut spans = [None];
        for (hold, want) in [
            (Hold::Start, start),
            (Hold::Whole, whole.then_some(hay.len())),
        ] {
            let found = m
                .try_spans_at(hay.as_bytes(), from, hold, &mut spans)
                .unwrap();
            let got = found.then(|| spans[0].map(|s| s.end)).flatten();
            assert_eq!(got, want, "{pattern:?} on {hay:?} from {from} {hold:?}");
        }
    }
    let many = StrMatcher::new(&"(a)".repeat(20)).unwrap();
    let mut spans = [None; 21];
    assert!(
        many.try_spans_at("a".repeat(20).as_bytes(), 0, Hold::Whole, &mut spans)
            .unwrap()
    );
    assert_eq!(spans[20], Some(Match { start: 19, end: 20 }));
    // Nothing matches past the end, where `re` would search from the end.
    let empty = StrMatcher::new("x*").unwrap();
    for hold in [Hold::Anywhere, Hold::Start, Hold::Whole] {
        for (from, want) in [(2, true), (3, false)] {
            let found = empty.try_spans_at(b"ab", from, hold, &mut []).unwrap();
            assert_eq!(found, want, "{hold:?} from {from}");
        }
    }
}

#[test]
fn a_python_bytes_template_writes_an_octal_escape_as_one_byte() {
    let m = StrMatcher::new("x").unwrap();
    for (template, text, bytes) in [
        (r"\200", &b"\xc2\x80"[..], &b"\x80"[..]),
        (r"\377-", b"\xc3\xbf-", b"\xff-"),
        (r"\07", b"\x07", b"\x07"),
        (r"\101", b"A", b"A"),
    ] {
        for (syntax, want) in [
            (ReplaceSyntax::Python, text),
            (ReplaceSyntax::PythonBytes, bytes),
        ] {
            let rep = m.try_replacement(template, syntax).unwrap();
            assert_eq!(&*m.replace_all(b"x", &rep), want, "{template} {syntax:?}");
        }
    }
    assert!(
        m.try_replacement(r"\400", ReplaceSyntax::PythonBytes)
            .is_err()
    );
}

/// `re.findall` gives two matches in `"a"` for the first two, the empty one and
/// then the backreference's `a`, which this iteration can't find.
#[cfg(feature = "backtracking")]
#[test]
fn refuses_an_empty_match_a_backreference_could_follow() {
    for dialect in [Dialect::Python, Dialect::Pcre] {
        let build = |p: &str| {
            StrMatcher::builder()
                .dialect(dialect)
                .backtracking(true)
                .build(p)
        };
        for pattern in [
            r"(?=(a))(?:|\1)",
            r"(?=(a))\1??",
            r"(?<=(a))(?:|\1)",
            r"(?=(?=(a)))(?:|\1)",
            r"(?=(?P<x>a))(?:|(?P=x))",
        ] {
            assert!(
                matches!(build(pattern), Err(BuildError::Dialect { hint, .. }) if hint == dialect::EMPTY_RETRY),
                "{pattern:?}"
            );
        }
        for pattern in [
            r"(a)\1?",
            r"(a)(?:|\1)",
            r"(?=(a))\1",
            r"(a)?\1*",
            r"(a*)\1*?",
            r"()|\1",
            r"()\b|\1",
            r"(?<=b)()|\1",
            r"(?=(a))(?:\1|)",
            r"(?=(a))\1?",
        ] {
            assert!(build(pattern).is_ok(), "{pattern:?}");
        }
    }
}

/// What a compile leaves for later: the regex behind a cheaper plan, and the classes of a dialect.
mod late {
    use std::sync::Barrier;

    use proptest::prelude::*;
    use regex_automata::meta;
    use regex_automata::util::primitives::PatternID;

    use super::line_end_cut::fixture;
    use super::*;
    use crate::sub::strmatch::strmatch::classify::{Engines, build_late};
    use crate::sub::strmatch::strmatch::dense::{by_count, by_texts, most_nfa_bytes};
    use crate::sub::strmatch::strmatch::dialect::{Read, Reading};
    use crate::sub::strmatch::strmatch::plan::{Plan, ShapeOp};
    use crate::sub::strmatch::strmatch::{js, pcre, py};

    const DIALECTS: [(Dialect, &str); 3] = [
        (
            Dialect::Python,
            include_str!("../../../../../../tests/fixtures/dialect/python.jsonl"),
        ),
        (
            Dialect::Pcre,
            include_str!("../../../../../../tests/fixtures/dialect/pcre2.jsonl"),
        ),
        (
            Dialect::JavaScript,
            include_str!("../../../../../../tests/fixtures/dialect/js.jsonl"),
        ),
    ];

    /// Patterns whose classes are the widest and whose lists share the most.
    const PATTERNS: [&str; 22] = [
        r"\w+",
        r"^\w+$",
        r"(\w+)=(\S+)",
        r"\W\D\S",
        r"(?s).{3,9}?",
        r"\p{L}{2,}-\P{L}*",
        r"[\x{800}-\x{FFFF}]",
        r"[\x{7F}-\x{10FFFF}]",
        r"[\x{D7FF}-\x{E000}]+",
        r"[\x{10000}-\x{10FFFF}]",
        r"[\x{80}\x{7FF}\x{800}\x{FFFF}\x{10000}]",
        r"[^a]",
        r"(?:[^a]?){7}",
        r"(?-u)[^a]+x{40}",
        "(a)|(b)|(?P<c>c(?P<d>d))",
        "(make|maple|maker|m|ma|mak|zapper|z|zap)",
        "abc|abd|ab|a|abcd|x|xy|xyz|xyzw",
        "(?:|a|ab|b)*",
        "((((a?)*)+){2}){3}",
        "a{0}b",
        "(a){0}(?P<n>b)c+",
        "",
    ];

    fn read(dialect: Dialect, pattern: &str, sets: bool) -> Result<Read, &'static str> {
        match dialect {
            Dialect::Python => py::syntax(pattern, sets, false),
            Dialect::Pcre => pcre::syntax(pattern, false, sets),
            _ => js::syntax(pattern, sets),
        }
    }

    fn tree(read: &Read) -> Option<Hir> {
        let reading = Reading {
            fold: false,
            java_dot: false,
            crlf: false,
            sets: &read.sets,
        };
        dialect::parse(&read.text, reading).ok()
    }

    /// Every pattern here and in the fixtures that the linear engines read.
    fn trees() -> Vec<Hir> {
        let mut parser = regex_syntax::ParserBuilder::new().utf8(false).build();
        let mut all: Vec<Hir> = PATTERNS.map(|p| parser.parse(p).unwrap()).into();
        for (dialect, rows) in DIALECTS {
            let reads = fixture(rows).0.into_iter().map(|p| read(dialect, &p, true));
            all.extend(reads.flatten().filter_map(|read| tree(&read)));
        }
        all
    }

    /// A count of the bytes `hir` takes that an NFA of it passes.
    fn passed(hir: &Hir) -> Option<usize> {
        let texts = |both| most_nfa_bytes(hir, &|class| by_texts(class, both));
        let ranges = most_nfa_bytes(hir, &by_count);
        let counts = [(ranges, true), (texts(true), true), (texts(false), false)];
        counts.into_iter().find_map(|(most, both)| {
            // The lazy DFA's second NFA reads back.
            let config = meta::Config::new().dfa(false).hybrid(both);
            let config = config.nfa_size_limit(Some(most));
            let mut builder = meta::Regex::builder();
            let fits = most > 1 << 26 || builder.configure(config).build_from_hir(hir).is_ok();
            (!fits).then_some(most)
        })
    }

    #[test]
    fn a_class_kept_apart_from_the_text_reads_as_it_does_written_out() {
        for (dialect, rows) in DIALECTS {
            let mut apart = 0;
            let own = [
                r"[\w-]+@\w",
                r"\w|a|\d",
                r"(?i)k\w[a-c]",
                r"(\W)\S*?\D{2}$",
                r"[^\s\S]",
            ];
            let patterns = fixture(rows).0;
            for pattern in patterns.iter().map(String::as_str).chain(own) {
                let (kept, whole) = (read(dialect, pattern, true), read(dialect, pattern, false));
                let (kept, whole) = match (kept, whole) {
                    (Ok(kept), Ok(whole)) => (kept, whole),
                    (kept, whole) => {
                        assert_eq!(kept.err(), whole.err(), "{dialect:?} {pattern:?}");
                        continue;
                    }
                };
                assert_eq!(kept.backtrack, whole.backtrack, "{dialect:?} {pattern:?}");
                assert!(whole.sets.is_empty(), "{dialect:?} {pattern:?}");
                assert_eq!(tree(&kept), tree(&whole), "{dialect:?} {pattern:?}");
                apart += usize::from(!kept.sets.is_empty());
            }
            assert!(apart >= 20, "{dialect:?}: {apart} patterns with a class");
        }
    }

    #[test]
    fn no_nfa_takes_more_than_the_most_it_may() {
        let trees = trees();
        assert!(trees.len() >= 200, "{} trees", trees.len());
        for hir in &trees {
            assert_eq!(passed(hir), None, "{hir:?}");
        }
    }

    /// Classes, words and bytes, under repeats, groups, lists and joins of one another.
    fn nested() -> impl Strategy<Value = String> {
        let near = |a: char, by: u32| char::from_u32(u32::from(a) + by).unwrap_or(a);
        let range = (any::<char>(), any::<char>(), 0_u32..5000).prop_map(move |(a, b, by)| {
            let b = if by < 4000 { near(a, by) } else { b };
            format!(
                r"\x{{{:X}}}-\x{{{:X}}}",
                u32::from(a.min(b)),
                u32::from(a.max(b))
            )
        });
        let class =
            prop::collection::vec(range, 1..6).prop_map(|all| format!("[{}]", all.concat()));
        let named = prop::sample::select(vec![
            r"\w",
            r"\W",
            r"\S",
            r"\p{Lu}",
            r"\P{Greek}",
            "(?-u:[^a])",
            "(?s-u:.)",
            "",
            "k",
            "caf\u{e9}",
        ]);
        let leaf = prop_oneof![3 => class, 2 => named.prop_map(str::to_owned)];
        leaf.prop_recursive(3, 12, 3, |sub| {
            let list = prop::collection::vec(sub.clone(), 2..4);
            prop_oneof![
                (sub.clone(), 0_u32..5, prop::option::of(0_u32..4)).prop_map(|(sub, min, more)| {
                    let max = more.map_or_else(String::new, |more| (min + more).to_string());
                    format!("(?:{sub}){{{min},{max}}}")
                }),
                sub.prop_map(|sub| format!("({sub})")),
                list.clone()
                    .prop_map(|list| format!("(?:{})", list.join("|"))),
                list.prop_map(|list| list.concat()),
            ]
        })
    }

    proptest! {
        #[test]
        fn no_nested_pattern_takes_more_than_the_most_it_may(pattern in nested()) {
            let mut parser = regex_syntax::ParserBuilder::new().utf8(false).build();
            let hir = parser.parse(&pattern).unwrap();
            prop_assert_eq!(passed(&hir), None, "{:?}", pattern);
        }
    }

    /// An NFA past what the estimate says still builds, where the first search that needs it asks.
    #[test]
    fn a_late_regex_builds_whatever_its_nfa_takes() {
        let hir = regex_syntax::parse(r"\w{20}").unwrap();
        let small = meta::Config::new().nfa_size_limit(Some(1000));
        for engines in [
            Engines::Fixed(small),
            Engines::Ladder {
                chars: false,
                short_texts: false,
            },
        ] {
            let regex = build_late(&hir, &engines);
            assert!(
                regex.is_match(&b"a".repeat(20)) && !regex.is_match(b"a"),
                "{engines:?}"
            );
        }
    }

    /// Up to the size limit and past it, a compile fails where the engine's own build does.
    #[test]
    fn a_pattern_too_big_still_fails_when_compiled() {
        let (mut failed, mut chains) = (0, 0);
        for class in [r"\w", r"\S", r"\d", "[^a]", r"[\w-]", "[a-z]"] {
            for count in [10, 100, 200, 400, 800, 1600, 3200, 6400] {
                let pattern = format!("^{class}{{{count}}}=");
                let hir = regex_syntax::parse(&pattern).unwrap();
                // The first engine built has neither DFA.
                let config = meta::Config::new().dfa(false).hybrid(false);
                let theirs = meta::Regex::builder()
                    .configure(config)
                    .build_from_hir(&hir);
                match (StrMatcher::new(&pattern), theirs) {
                    (Ok(m), Ok(_)) => chains += usize::from(m.plan.chain().is_some()),
                    (
                        Err(BuildError::Compile {
                            pattern: named,
                            source,
                            ..
                        }),
                        Err(theirs),
                    ) => {
                        assert_eq!((named, source.to_string()), (pattern, theirs.to_string()));
                        failed += 1;
                    }
                    (ours, theirs) => panic!("{pattern}: {ours:?} and {theirs:?}"),
                }
            }
        }
        assert!(
            failed >= 5 && chains >= 3,
            "{failed} too big, {chains} chains"
        );
    }

    #[test]
    fn a_regex_is_built_by_the_first_text_that_needs_it() {
        // (pattern, a text the chain settles, one it doesn't)
        let rows = [
            (r"\w+", " caf\u{e9} ", "\u{4e2d}"),
            (r"^\w+$", "caf\u{e9}", "\u{4e2d}"),
            (r"(\w+)=(\S+)", "k=v \u{e9}", "\u{4e2d}=v"),
            (r"\w+=\S+$", "k=v", "\u{4e2d}=v"),
            (r"-?\d+", "caf\u{e9} -4", "\u{966}"),
        ];
        for (pattern, plain, wide) in rows {
            let m = StrMatcher::new(pattern).unwrap();
            let has_regex = || m.plan.chain().unwrap().has_regex();
            for hay in ["", "  ", plain].map(str::as_bytes) {
                let _ = (m.is_match(hay), m.find(hay), m.captures(hay));
                let _ = (m.find_iter(hay).count(), m.split(hay).count());
            }
            assert!(m.is_match(plain.as_bytes()) && !has_regex(), "{pattern}");
            assert!(m.is_match(wide.as_bytes()) && has_regex(), "{pattern}");
        }
        let m = StrMatcher::new("(GET|POST) /").unwrap();
        let regex = m.groups.anchored.as_ref().unwrap();
        assert!(!m.is_match(b"PUT /") && m.find(b"GET /").is_some());
        assert!(std::sync::LazyLock::get(regex).is_none());
        assert_eq!(
            m.captures(b"a POST /")
                .unwrap()
                .get(1)
                .map(|g| (g.start, g.end)),
            Some((2, 6))
        );
        assert!(std::sync::LazyLock::get(regex).is_some());
    }

    /// The groups a compile names are those of the regex it leaves.
    #[test]
    fn groups_are_named_as_the_regex_names_them() {
        let mut read = 0;
        for (dialect, rows) in DIALECTS {
            let own = [
                "(a){0}(?P<n>b)c+",
                "(?P<x>[a-z]+)=(?:(\\d+))",
                "(?P<v>GET|(PUT))/",
            ];
            for pattern in fixture(rows).0.iter().map(String::as_str).chain(own) {
                let Ok(m) = StrMatcher::builder().dialect(dialect).build(pattern) else {
                    continue;
                };
                let names =
                    |info: &regex_automata::util::captures::GroupInfo| -> Vec<Option<String>> {
                        let names = info.pattern_names(PatternID::ZERO);
                        names.map(|name| name.map(str::to_owned)).collect()
                    };
                let ours = names(&m.groups.info);
                let theirs = match (&m.groups.anchored, m.plan) {
                    (Some(regex), _) => names(regex.group_info()),
                    (None, Plan::Shape(ShapeOp::Chain(chain))) => {
                        names(chain.own_regex().group_info())
                    }
                    _ => continue,
                };
                assert_eq!(ours, theirs, "{pattern:?}");
                read += 1;
            }
        }
        assert!(read >= 10, "{read} patterns");
    }

    #[test]
    fn threads_that_need_a_regex_at_once_get_the_same_answers() {
        let hay = "\u{4e2d}\u{6587}=\u{503c} k=v";
        let (m, all) = (StrMatcher::new(r"(\w+)=(\S+)").unwrap(), Barrier::new(8));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    all.wait();
                    let found: Vec<_> = m
                        .find_iter(hay.as_bytes())
                        .map(|m| (m.start, m.end))
                        .collect();
                    assert_eq!(found, [(0, 10), (11, 14)]);
                });
            }
        });
    }
}
