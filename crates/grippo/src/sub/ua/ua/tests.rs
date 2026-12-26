// Project:   grippo
// File:      crates/grippo/src/sub/ua/ua/tests.rs
// Purpose:   Hand-written rule tables, ua-parser as the reference, and uap-core's own test files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that can't load its inputs has failed"
)]

use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

use crate::sub::core::Tier;
use proptest::prelude::*;
use serde::Deserialize;

use super::*;

fn ua_rule(regex: &str, repl: [Option<&str>; 5]) -> UserAgentRule {
    let s = |i: usize| repl[i].map(str::to_owned);
    UserAgentRule {
        regex: regex.into(),
        family_replacement: s(0),
        v1_replacement: s(1),
        v2_replacement: s(2),
        v3_replacement: s(3),
        v4_replacement: s(4),
    }
}

fn os_rule(regex: &str, repl: [Option<&str>; 5]) -> OsRule {
    let s = |i: usize| repl[i].map(str::to_owned);
    OsRule {
        regex: regex.into(),
        os_replacement: s(0),
        os_v1_replacement: s(1),
        os_v2_replacement: s(2),
        os_v3_replacement: s(3),
        os_v4_replacement: s(4),
    }
}

fn device_rule(regex: &str, folded: bool, repl: [Option<&str>; 3]) -> DeviceRule {
    let s = |i: usize| repl[i].map(str::to_owned);
    DeviceRule {
        regex: regex.into(),
        regex_flag: folded.then_some(RegexFlag::IgnoreCase),
        device_replacement: s(0),
        brand_replacement: s(1),
        model_replacement: s(2),
    }
}

/// Rules that take each resolver path: family text, `$1` and group, version
/// text and groups, OS and device templates that trim to nothing, a folded
/// device rule, a rule with no literal worth searching, and two rules that
/// both match where rule order decides.
fn hand_rules() -> Rules {
    const N: Option<&str> = None;
    Rules {
        user_agent_parsers: vec![
            ua_rule(r"(Firefox)/(\d+)\.(\d+)(?:\.(\d+))?", [N; 5]),
            ua_rule(r"Edg/(\d+)", [Some("Edge"), Some("$1"), N, N, N]),
            ua_rule(
                r"(Chrome|Chromium)/(\d+)\.(\d+)",
                [Some("$1 Browser"), N, N, Some("x"), N],
            ),
            ua_rule(r"(UC? ?Browser|U3)[ /]?(\d+)", [N; 5]),
            ua_rule(r"Chrome", [Some("Late Chrome"), N, N, N, N]),
            ua_rule(r"Bot(\d*)", [Some(""), N, N, N, N]),
            ua_rule(r"Pending", [N; 5]),
        ],
        os_parsers: vec![
            os_rule(
                r"Windows NT (\d+)\.(\d+)",
                [Some("Windows"), Some("$1"), Some("$2 "), Some(" "), N],
            ),
            os_rule(r"Android (\d+)(?:\.(\d+))?", [N, N, N, N, N]),
            os_rule(r"(Linux) ?(x86_64)?", [Some("$1 $2"), Some("$3"), N, N, N]),
        ],
        device_parsers: vec![
            device_rule(
                r"; *(SM-[A-Z]\d+)",
                true,
                [Some("Samsung $1"), Some("Samsung"), N],
            ),
            device_rule(r"(iPhone|iPad)", false, [N, Some("Apple"), Some("$1")]),
            device_rule(
                r"; ([A-Z]{2})(\d{3})\)",
                false,
                [Some("$1-$2"), Some("  "), Some("$9")],
            ),
        ],
    }
}

/// ua-parser built from the same rules.
fn oracle(rules: &Rules) -> ua_parser::Extractor<'static> {
    try_oracle(rules).unwrap()
}

fn try_oracle(rules: &Rules) -> Result<ua_parser::Extractor<'static>, ua_parser::Error> {
    let c = |s: &Option<String>| s.clone().map(Cow::Owned);
    ua_parser::Extractor::try_from(ua_parser::Regexes {
        user_agent_parsers: rules
            .user_agent_parsers
            .iter()
            .map(|r| ua_parser::user_agent::Parser {
                regex: r.regex.clone().into(),
                family_replacement: c(&r.family_replacement),
                v1_replacement: c(&r.v1_replacement),
                v2_replacement: c(&r.v2_replacement),
                v3_replacement: c(&r.v3_replacement),
                v4_replacement: c(&r.v4_replacement),
            })
            .collect(),
        os_parsers: rules
            .os_parsers
            .iter()
            .map(|r| ua_parser::os::Parser {
                regex: r.regex.clone().into(),
                os_replacement: c(&r.os_replacement),
                os_v1_replacement: c(&r.os_v1_replacement),
                os_v2_replacement: c(&r.os_v2_replacement),
                os_v3_replacement: c(&r.os_v3_replacement),
                os_v4_replacement: c(&r.os_v4_replacement),
            })
            .collect(),
        device_parsers: rules
            .device_parsers
            .iter()
            .map(|r| ua_parser::device::Parser {
                regex: r.regex.clone().into(),
                regex_flag: r.regex_flag.map(|_| ua_parser::device::Flag::IgnoreCase),
                device_replacement: c(&r.device_replacement),
                brand_replacement: c(&r.brand_replacement),
                model_replacement: c(&r.model_replacement),
            })
            .collect(),
    })
}

/// Up to five fields of one domain's answer, as text.
type Fields = Vec<Option<String>>;

/// The owned text of each field.
fn owned(c: Option<Cow<'_, str>>) -> Option<String> {
    c.map(Cow::into_owned)
}

fn text(c: Option<&str>) -> Option<String> {
    c.map(str::to_owned)
}

fn ours(parser: &UaParser, domain: Domain, ua: &str, scratch: &mut UaScratch) -> Option<Fields> {
    match domain {
        Domain::UserAgent => parser.user_agent_with(ua, scratch).map(|v| {
            let family = Some(v.family.into_owned());
            vec![
                family,
                text(v.major),
                text(v.minor),
                text(v.patch),
                text(v.patch_minor),
            ]
        }),
        Domain::Os => parser.os_with(ua, scratch).map(|v| {
            let family = Some(v.family.into_owned());
            vec![
                family,
                owned(v.major),
                owned(v.minor),
                owned(v.patch),
                owned(v.patch_minor),
            ]
        }),
        Domain::Device => parser
            .device_with(ua, scratch)
            .map(|v| vec![Some(v.family.into_owned()), owned(v.brand), owned(v.model)]),
    }
}

fn theirs(uap: &ua_parser::Extractor<'_>, domain: Domain, ua: &str) -> Option<Fields> {
    match domain {
        Domain::UserAgent => uap.ua.extract(ua).map(|v| {
            let family = Some(v.family.into_owned());
            vec![
                family,
                text(v.major),
                text(v.minor),
                text(v.patch),
                text(v.patch_minor),
            ]
        }),
        Domain::Os => uap.os.extract(ua).map(|v| {
            let family = Some(v.os.into_owned());
            vec![
                family,
                owned(v.major),
                owned(v.minor),
                owned(v.patch),
                owned(v.patch_minor),
            ]
        }),
        Domain::Device => uap
            .dev
            .extract(ua)
            .map(|v| vec![Some(v.device.into_owned()), owned(v.brand), owned(v.model)]),
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "a case row's answer is Some or None"
)]
fn fields(f: &[Option<&str>]) -> Option<Fields> {
    Some(f.iter().map(|v| v.map(str::to_owned)).collect())
}

/// Each string and what each domain gives for it, `None` for no match.
#[test]
fn hand_rules_fill_fields_as_ua_parser_does() {
    use Domain::{Device, Os, UserAgent};
    let n: Option<&str> = None;
    let cases: &[(Domain, &str, Option<Fields>)] = &[
        (
            UserAgent,
            "Mozilla/5.0 Firefox/133.0",
            fields(&[Some("Firefox"), Some("133"), Some("0"), n, n]),
        ),
        (
            UserAgent,
            "Firefox/133.0.2",
            fields(&[Some("Firefox"), Some("133"), Some("0"), Some("2"), n]),
        ),
        (
            UserAgent,
            "Chrome/120.0 Edg/120",
            fields(&[Some("Edge"), Some("$1"), n, n, n]),
        ),
        (
            UserAgent,
            "Chromium/99.1",
            fields(&[
                Some("Chromium Browser"),
                Some("99"),
                Some("1"),
                Some("x"),
                n,
            ]),
        ),
        (
            UserAgent,
            "UCBrowser/11",
            fields(&[Some("UCBrowser"), Some("11"), n, n, n]),
        ),
        (
            UserAgent,
            "U3/2 always tried",
            fields(&[Some("U3"), Some("2"), n, n, n]),
        ),
        (
            UserAgent,
            "Chrome only",
            fields(&[Some("Late Chrome"), n, n, n, n]),
        ),
        (UserAgent, "Bot", fields(&[Some(""), n, n, n, n])),
        (UserAgent, "Bot42", fields(&[Some("42"), n, n, n, n])),
        (UserAgent, "Pending", fields(&[Some(""), n, n, n, n])),
        (UserAgent, "", None),
        (UserAgent, "Safari/605", None),
        (UserAgent, "firefox/133.0", None),
        (
            Os,
            "Windows NT 10.0",
            fields(&[Some("Windows"), Some("10"), Some("0"), n, n]),
        ),
        (Os, "Android 14", fields(&[Some("14"), n, n, n, n])),
        (
            Os,
            "Android 14.1",
            fields(&[Some("14"), Some("1"), n, n, n]),
        ),
        (Os, "Linux", fields(&[Some("Linux"), n, n, n, n])),
        (
            Os,
            "Linux x86_64",
            fields(&[Some("Linux x86_64"), n, n, n, n]),
        ),
        (Os, "Mac OS X", None),
        (
            Device,
            "Android; sm-g991b",
            fields(&[Some("Samsung sm-g991"), Some("Samsung"), Some("sm-g991")]),
        ),
        (
            Device,
            "Android; SM-G991B",
            fields(&[Some("Samsung SM-G991"), Some("Samsung"), Some("SM-G991")]),
        ),
        (
            Device,
            "iPhone OS 17",
            fields(&[Some("iPhone"), Some("Apple"), Some("iPhone")]),
        ),
        (Device, "iphone", None),
        (Device, "(X; AB123)", fields(&[Some("AB-123"), n, n])),
        (Device, "Mozilla/5.0", None),
    ];
    let rules = hand_rules();
    let p = UaParser::new(&rules).unwrap();
    let x = oracle(&rules);
    let mut s = p.scratch();
    for (d, ua, want) in cases {
        assert_eq!(&ours(&p, *d, ua, &mut s), want, "{d} {ua:?}");
        assert_eq!(&theirs(&x, *d, ua), want, "ua-parser {d} {ua:?}");
    }
}

#[test]
fn parse_gives_all_three_and_borrows_where_it_can() {
    let p = UaParser::new(&hand_rules()).unwrap();
    let mut s = p.scratch();
    let ua = "Mozilla/5.0 (Linux; Android 14; SM-A515F) Firefox/133.0";
    let c = p.parse_with(ua, &mut s);
    let agent = c.user_agent.unwrap();
    assert!(matches!(agent.family, Cow::Borrowed("Firefox")));
    let os = c.os.unwrap();
    assert!(matches!(os.family, Cow::Borrowed("14")));
    assert_eq!(os.major, None);
    let device = c.device.unwrap();
    assert!(matches!(device.family, Cow::Owned(ref f) if f == "Samsung SM-A515"));
    assert!(matches!(device.brand, Some(Cow::Borrowed("Samsung"))));
    assert_eq!(
        p.parse_with("curl/8.0", &mut s),
        Client {
            user_agent: None,
            os: None,
            device: None
        }
    );
}

/// A pruned table leaves every candidate the full clauses leave and a few
/// more, and gives the answers the full one gives, on every string of the
/// corpus as written, upper-cased and lower-cased. The device lists alone are
/// 16,129 of them.
#[test]
fn pruned_tables_give_the_answers_of_the_full_ones() {
    use crate::sub::ua::shared_tests::corpus::for_each_record;
    let mut yaml = String::new();
    for_each_record("ua-rules", |r| {
        yaml = String::from_utf8_lossy(r.bytes).into_owned();
    });
    let rules: Rules = serde_saphyr::from_str(&yaml).unwrap();
    let full = UaParser::unpruned(&rules).unwrap();
    let pruned = UaParser::new(&rules).unwrap();
    let (mut sf, mut sp) = (full.scratch(), pruned.scratch());
    let mut strings = 0_usize;
    // Per domain, as written: candidates and regex runs, full then pruned.
    let mut load = [[0_usize; 4]; 3];
    for_each_record("ua", |r| {
        let Ok(ua) = std::str::from_utf8(r.bytes) else {
            return;
        };
        strings += 1;
        for variant in [ua.to_owned(), ua.to_uppercase(), ua.to_lowercase()] {
            for domain in Domain::ALL.iter().copied() {
                let d = domain as usize;
                let (won_full, won_pruned) = (
                    full.table(domain).first(&variant, &mut sf.tables[d]),
                    pruned.table(domain).first(&variant, &mut sp.tables[d]),
                );
                let (all, some) = (&sf.tables[d].candidates, &sp.tables[d].candidates);
                for c in all {
                    assert!(
                        some.binary_search(c).is_ok(),
                        "{domain} {variant:?}: rule {c}"
                    );
                }
                assert_eq!(won_full, won_pruned, "{domain} {variant:?}");
                if variant == ua {
                    let runs = |won: Option<usize>, c: &[u32]| {
                        won.map_or(c.len(), |w| {
                            c.iter().position(|&x| x as usize == w).map_or(0, |k| k + 1)
                        })
                    };
                    load[d][0] += all.len();
                    load[d][1] += runs(won_full, all);
                    load[d][2] += some.len();
                    load[d][3] += runs(won_pruned, some);
                }
                assert_eq!(
                    ours(&full, domain, &variant, &mut sf),
                    ours(&pruned, domain, &variant, &mut sp),
                    "{domain} {variant:?}"
                );
            }
        }
    });
    assert!(strings >= 16_129, "{strings} strings");
    for domain in Domain::ALL.iter().copied() {
        #[allow(clippy::cast_precision_loss, reason = "counts far below 2^52")]
        let n = |v: usize| v as f64 / strings as f64;
        let l = load[domain as usize];
        println!(
            "{domain}: signatures {} to {}, a set of {} bytes, candidates a string {:.2} to {:.2}, regex runs {:.2} to {:.2}",
            full.table(domain).set.len(),
            pruned.table(domain).set.len(),
            pruned.table(domain).set.memory_usage(),
            n(l[0]),
            n(l[2]),
            n(l[1]),
            n(l[3]),
        );
    }
}

/// The plain forms take their buffers from the parser's pool and give what
/// the `_with` forms give, from several threads at once, and a pooled buffer
/// that one string grew stays small.
#[test]
fn plain_forms_give_what_the_with_forms_give_on_every_thread() {
    let p = UaParser::new(&hand_rules()).unwrap();
    let uas = [
        "Mozilla/5.0 (Linux; Android 14; SM-A515F) Firefox/133.0",
        "curl/8.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) Safari/604.1",
    ];
    let want: Vec<_> = {
        let mut s = p.scratch();
        uas.iter().map(|ua| p.parse_with(ua, &mut s)).collect()
    };
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..200 {
                    for (ua, want) in uas.iter().zip(&want) {
                        assert_eq!(&p.parse(ua), want, "{ua}");
                        assert_eq!(p.user_agent(ua), want.user_agent, "{ua}");
                        assert_eq!(p.os(ua), want.os, "{ua}");
                        assert_eq!(p.device(ua), want.device, "{ua}");
                    }
                }
            });
        }
    });
    let p = UaParser::new(&Rules {
        os_parsers: vec![os_rule("(.+)", [Some("$1"), None, None, None, None])],
        ..Rules::default()
    })
    .unwrap();
    let long = "x".repeat(200_000);
    assert_eq!(p.os(&long).unwrap().family, long);
    let guard = p.pool.get(|| p.scratch());
    assert!(
        guard.buf.capacity() <= crate::sub::core::lease::KEEP_BYTES,
        "{}",
        guard.buf.capacity()
    );
    drop(guard);
}

const POOL_UA: &str = "Mozilla/5.0 (Linux; Android 14; SM-A515F) Firefox/133.0";

/// A parser whose pool has 2 slots, so every count below is exact.
fn small_pool() -> UaParser {
    let mut p = UaParser::new(&hand_rules()).unwrap();
    p.pool = Pool::with_slots(2);
    p
}

/// The first lookup builds one scratch and the owner keeps it, and a scratch
/// the caller made for itself isn't the pool's.
#[test]
fn a_warm_up_builds_one_scratch_and_an_unpooled_one_is_not_counted() {
    let p = small_pool();
    assert_eq!(p.pool.made(), 0);
    let _ = p.parse(POOL_UA);
    assert_eq!(p.pool.made(), 1);
    drop(p.scratch());
    assert_eq!(p.pool.made(), 1, "an unpooled scratch counts");
    for _ in 0..50 {
        let _ = p.parse(POOL_UA);
    }
    assert_eq!(p.pool.made(), 1, "a quiet lookup rebuilt");
}

/// 64 scratches held at once are 64 made. Returned, the pool keeps at most
/// its slots and the owner's and frees the rest.
#[test]
fn sixty_four_held_scratches_are_sixty_four_made_and_the_pool_keeps_its_slots() {
    let p = small_pool();
    let barrier = std::sync::Barrier::new(64);
    std::thread::scope(|scope| {
        for _ in 0..64 {
            scope.spawn(|| {
                let held = p.pool.get(|| p.scratch());
                barrier.wait();
                // Every thread holds one: all 64 are made.
                assert_eq!(p.pool.made(), 64);
                barrier.wait();
                drop(held);
            });
        }
    });
    assert_eq!(p.pool.made(), 64);
    assert_eq!(p.pool.slots(), 2);
    assert!(p.pool.spares() <= 2, "{} spares, 2 slots", p.pool.spares());
}

/// A scratch dropped by an unwind goes back like any other.
#[test]
fn an_unwind_returns_the_scratch() {
    let p = small_pool();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = p.pool.get(|| p.scratch());
        panic!("a lookup unwinds");
    }));
    assert!(caught.is_err());
    assert_eq!(p.pool.made(), 1);
    let _ = p.parse(POOL_UA);
    assert_eq!(p.pool.made(), 1, "reused");
}

/// Many threads on short holds leave the pool within its slots, and a quiet
/// phase on another thread builds nothing.
#[test]
fn what_is_kept_after_contention_is_bounded_and_serves_a_quiet_thread() {
    let p = small_pool();
    // Joined by hand: a scope's own wait ends before a thread's thread-locals
    // drop, so the owner may not read as exited yet.
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..64)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..300 {
                        let _ = p.parse(POOL_UA);
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
    });
    assert!(
        p.pool.spares() <= p.pool.slots(),
        "{} spares",
        p.pool.spares()
    );
    let made = p.pool.made();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                for _ in 0..200 {
                    let _ = p.parse(POOL_UA);
                }
            })
            .join()
            .unwrap();
    });
    assert_eq!(p.pool.made(), made, "a quiet phase rebuilt");
}

#[test]
fn empty_table_matches_nothing() {
    let p = UaParser::new(&Rules::default()).unwrap();
    let mut s = p.scratch();
    for ua in ["", "Mozilla/5.0 Firefox/133.0"] {
        assert!(p.user_agent_with(ua, &mut s).is_none());
        assert!(p.os_with(ua, &mut s).is_none());
        assert!(p.device_with(ua, &mut s).is_none());
    }
    for d in Domain::ALL.iter().copied() {
        assert_eq!(p.tier_counts(d).total(), 0);
    }
}

#[test]
fn bad_rules_name_the_rule() {
    let bad = |rules: Rules| UaParser::new(&rules).unwrap_err();
    let one_ua = |r| Rules {
        user_agent_parsers: vec![ua_rule("ok", [None; 5]), r],
        ..Rules::default()
    };
    let e = bad(one_ua(ua_rule("(unclosed", [None; 5])));
    assert!(
        matches!(
            e,
            UaError::Pattern {
                domain: Domain::UserAgent,
                index: 1,
                ..
            }
        ),
        "{e}"
    );
    let e = bad(one_ua(ua_rule("", [None; 5])));
    assert!(matches!(e, UaError::Pattern { index: 1, .. }), "{e}");
    for folded in [false, true] {
        let rules = Rules {
            device_parsers: vec![device_rule("", folded, [None; 3])],
            ..Rules::default()
        };
        let e = UaParser::new(&rules).expect_err(&format!("folded {folded}: built"));
        assert!(
            matches!(
                &e,
                UaError::Pattern { domain: Domain::Device, index: 0, source }
                    if matches!(**source, BuildError::Empty)
            ),
            "folded {folded}: {e}"
        );
    }
    let e = bad(one_ua(ua_rule(
        "NoGroup",
        [Some("$1 x"), None, None, None, None],
    )));
    assert!(matches!(e, UaError::MissingGroup { index: 1 }), "{e}");
    let e = bad(Rules {
        device_parsers: vec![device_rule("a(?=b)", false, [None; 3])],
        ..Rules::default()
    });
    assert!(
        matches!(
            e,
            UaError::Pattern {
                domain: Domain::Device,
                index: 0,
                ..
            }
        ),
        "{e}"
    );
    assert_eq!(e.to_string().split(':').next(), Some("ua"));
}

/// A pattern that can match part of a character, or opens a repeat it doesn't
/// close, is one ua-parser refuses too.
#[test]
fn patterns_ua_parser_refuses_are_refused() {
    for regex in [r"(?-u:(.))", r"(?-u:(\xC3))", r"{a}(\d)", r"a{\d"] {
        let rules = Rules {
            os_parsers: vec![os_rule(regex, [Some("$1"), None, None, None, None])],
            ..Rules::default()
        };
        let refused = UaParser::new(&rules).err();
        assert!(
            matches!(refused, Some(UaError::Pattern { index: 0, .. })),
            "{regex}: {refused:?}"
        );
        assert!(try_oracle(&rules).is_err(), "ua-parser takes {regex}");
    }
}

/// An ASCII `\B` holds inside a character past ASCII, where neither parser
/// matches a string.
#[test]
fn an_empty_match_inside_a_character_is_none() {
    let rules = Rules {
        user_agent_parsers: vec![ua_rule(
            r"(?-u:\B)",
            [Some("Inside"), None, None, None, None],
        )],
        ..Rules::default()
    };
    let (p, x) = (UaParser::new(&rules).unwrap(), oracle(&rules));
    let mut s = p.scratch();
    for ua in ["a\u{e9}b", "ab", "a", "a\u{e9} \u{e9}"] {
        let got = ours(&p, Domain::UserAgent, ua, &mut s);
        assert_eq!(got, theirs(&x, Domain::UserAgent, ua), "{ua:?}");
    }
}

#[test]
fn a_scratch_from_another_parser_is_rebuilt() {
    let small = UaParser::new(&Rules {
        user_agent_parsers: vec![ua_rule("(Other)", [None; 5])],
        ..Rules::default()
    })
    .unwrap();
    let p = UaParser::new(&hand_rules()).unwrap();
    let mut s = small.scratch();
    let agent = p.user_agent_with("Firefox/1.2", &mut s).unwrap();
    assert_eq!((&*agent.family, agent.major), ("Firefox", Some("1")));
    assert!(small.user_agent_with("Firefox/1.2", &mut s).is_none());
}

/// A scratch is for the parser that made it, even when another parser has as
/// many rules: the named groups a template reads belong to one parser's rules.
#[test]
fn a_scratch_from_a_parser_with_as_many_rules_is_rebuilt() {
    let one_rule = |regex: &str| {
        UaParser::new(&Rules {
            os_parsers: vec![os_rule(regex, [Some("$2-${name}"), None, None, None, None])],
            ..Rules::default()
        })
        .unwrap()
    };
    let (a, b) = (
        one_rule(r"(?P<other>x) (\d)"),
        one_rule(r"(?P<name>y) (\d)"),
    );
    let mut scratch = a.scratch();
    assert_eq!(&*a.os_with("x 1", &mut scratch).unwrap().family, "1-");
    assert_eq!(&*b.os_with("y 1", &mut scratch).unwrap().family, "1-y");
    assert_eq!(&*a.os_with("x 1", &mut scratch).unwrap().family, "1-");
}

/// A rule flagged to ignore case folds Unicode, as ua-parser's regex does: the
/// Kelvin sign and the long s are `k` and `s`.
#[test]
fn a_folded_rule_folds_unicode_as_ua_parser_does() {
    const N: Option<&str> = None;
    let rules = Rules {
        device_parsers: vec![
            device_rule("(Kit)", true, [N; 3]),
            device_rule("(samsung)", true, [N; 3]),
            device_rule("(ascii)", false, [N; 3]),
            device_rule(r"(\x{212A}elvin)", true, [N; 3]),
            device_rule(r"(\x{17F}ilver)", true, [N; 3]),
            // Folding both sides leaves `[AaBb]`, where the text as written leaves `a`.
            device_rule("(X[ab&&aB])", true, [N; 3]),
            device_rule("(Q[a-c--[^A]]Z)", true, [N; 3]),
        ],
        ..Rules::default()
    };
    let p = UaParser::new(&rules).unwrap();
    let x = oracle(&rules);
    let mut s = p.scratch();
    let cases = [
        ("kelvin", true),
        ("KELVIN", true),
        ("\u{212a}elvin", true),
        ("silver", true),
        ("SILVER", true),
        ("gold", false),
        ("Kit", true),
        ("kit", true),
        ("\u{212a}it", true),
        ("SAMSUNG", true),
        ("\u{17f}am\u{17f}ung", true),
        ("Sam\u{17f}ung phone", true),
        ("ASCII", false),
        ("ascii", true),
        ("Kat", false),
        ("Xa", true),
        ("Xb", true),
        ("xB", true),
        ("Xc", false),
        ("QaZ", true),
        ("qAz", true),
        ("qbz", false),
    ];
    for (ua, hit) in cases {
        let got = ours(&p, Domain::Device, ua, &mut s);
        assert_eq!(got.is_some(), hit, "{ua:?}");
        assert_eq!(got, theirs(&x, Domain::Device, ua), "ua-parser {ua:?}");
    }
}

#[test]
fn parser_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<UaParser>();
    check::<UaScratch>();
}

#[test]
fn rules_deserialise_in_regexes_yaml_shape() {
    let text = r#"{
        "user_agent_parsers": [{"regex": "(Foo)/(\\d+)", "v1_replacement": "1", "other": 3}],
        "device_parsers": [{"regex": "bar", "regex_flag": "i", "model_replacement": null}]
    }"#;
    let rules: Rules = serde_json::from_str(text).unwrap();
    assert!(rules.os_parsers.is_empty());
    assert_eq!(
        rules.user_agent_parsers[0].v1_replacement.as_deref(),
        Some("1")
    );
    assert_eq!(
        rules.device_parsers[0].regex_flag,
        Some(RegexFlag::IgnoreCase)
    );
    let bad = r#"{"device_parsers": [{"regex": "x", "regex_flag": "g"}]}"#;
    assert!(serde_json::from_str::<Rules>(bad).is_err());
}

#[test]
fn rewrite_reads_patterns_as_ua_parser_does() {
    let cases = [
        (r".{0,2}x", r".{0,2}x"),
        (r"a{0,100}b{1,1000}", "a*b+"),
        (r"a{2,100}", r"a{2,100}"),
        (r"a{0,99}", r"a{0,99}"),
        (r"a{0,}", r"a{0,}"),
        (r"[{0,100}]", r"[{0,100}]"),
        (r"\{0,100}", r"\{0,100}"),
        (r"{0,100}", r"{0,100}"),
        (r"\d\D\w\W", "[0-9][^0-9][A-Za-z0-9_][^A-Za-z0-9_]"),
        (r"[\d.]", "[[0-9].]"),
        (r"\\d", r"\\d"),
        (r"\s\b\.", r"\s\b\."),
        (r"[]a]{0,100}", r"[]a]{0,100}"),
        ("tail\\", "tail\\"),
        ("", ""),
    ];
    for (re, want) in cases {
        assert_eq!(literals::rewrite(re), want, "{re}");
    }
}

#[test]
fn required_literals_follow_the_pattern() {
    use literals::{Required, required};
    let lits = |s: &[&str]| s.iter().map(|l| l.as_bytes().to_vec()).collect::<Vec<_>>();
    let cases: Vec<(&str, usize, Required)> = vec![
        (
            r"Firefox/[0-9]+",
            3,
            Required::Clauses(vec![lits(&["Firefox/"])]),
        ),
        (
            r"(Chrome|Chromium)/",
            3,
            Required::Clauses(vec![lits(&["Chrome/"]), lits(&["Chromium/"])]),
        ),
        (
            r"Edg/[0-9]+ Mobile",
            3,
            Required::Clauses(vec![lits(&[" Mobile", "Edg/"])]),
        ),
        (
            r"(?:IE|U3) ",
            3,
            Required::Clauses(vec![lits(&["IE "]), lits(&["U3 "])]),
        ),
        (r"(?:IE|U3)[0-9]", 3, Required::Nothing),
        (
            r"(?:IE|U3)[0-9]",
            2,
            Required::Clauses(vec![lits(&["IE"]), lits(&["U3"])]),
        ),
        (r"[0-9]+", 2, Required::Nothing),
        (r"x?", 2, Required::Nothing),
    ];
    for (re, min, want) in cases {
        let hir = regex_syntax::parse(re).unwrap();
        assert_eq!(required(&hir, min, false), want, "{re}");
    }
    // A folded rule is held to its literals on an ASCII string alone, so the long s and
    // the branch past ASCII ask for nothing there.
    let hir = regex_syntax::parse("(?i)Kiss|Caf\u{e9}").unwrap();
    assert_eq!(
        required(&hir, 3, true),
        Required::Clauses(vec![lits(&["kiss"])])
    );
}

/// A rule of many small groups is one literal, read in work near its length.
#[test]
fn a_long_rule_is_read_in_linear_work() {
    let work = |groups: usize| {
        let hir = regex_syntax::parse(&"(a)".repeat(groups)).unwrap();
        let want = literals::Required::Clauses(vec![vec![vec![b'a'; groups]]]);
        // Outside the count too, which a host with no counter never runs.
        assert_eq!(literals::required(&hir, 3, false), want);
        grippo_testkit::instructions::user_instructions(|| {
            literals::required(&hir, 3, false);
        })
    };
    match (work(8_000), work(64_000)) {
        (Ok(short), Ok(long)) => assert!(
            long < 12 * short,
            "{short} instructions, {long} at 8 times the length"
        ),
        (Err(why), _) | (_, Err(why)) => {
            grippo_testkit::instructions::not_counted("a long rule's read", &why);
        }
    }
}

/// The hand rules built once for every proptest case.
static HAND: LazyLock<(UaParser, ua_parser::Extractor<'static>)> = LazyLock::new(|| {
    let rules = hand_rules();
    (UaParser::new(&rules).unwrap(), oracle(&rules))
});

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Strings built from the hand rules' pieces give ua-parser's answer in
    /// every domain.
    #[test]
    fn hand_rules_agree_with_ua_parser(parts in proptest::collection::vec(
        prop_oneof![
            Just("Firefox/"), Just("Chrome/"), Just("chromium/"), Just("Edg/"), Just("UC Browser"),
            Just("U3"), Just("Bot"), Just("Windows NT "), Just("Android "), Just("Linux"),
            Just(" x86_64"), Just("; SM-"), Just("; sm-"), Just("iPhone"), Just("; AB"), Just(")"),
            Just("1"), Just("23"), Just("."), Just(" "), Just("/"), Just("G"), Just("\u{e9}"),
        ],
        0..10,
    )) {
        let (p, x) = &*HAND;
        let mut s = p.scratch();
        let ua: String = parts.concat();
        for d in Domain::ALL.iter().copied() {
            prop_assert_eq!(ours(p, d, &ua, &mut s), theirs(x, d, &ua), "{} {:?}", d, ua);
        }
    }
}

// ---------------------------------------------------------------------------
// uap-core's own test files, from the directory GRIPPO_UAP_CORE names
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TestFile {
    test_cases: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    user_agent_string: String,
    family: Option<String>,
    major: Option<String>,
    minor: Option<String>,
    patch: Option<String>,
    patch_minor: Option<String>,
    brand: Option<String>,
    model: Option<String>,
}

impl TestCase {
    /// The expected fields, the browser's empty versions read as none.
    fn expected(self, d: Domain) -> Fields {
        let blank = |v: Option<String>| v.filter(|s| !s.is_empty());
        match d {
            Domain::UserAgent => vec![
                self.family,
                blank(self.major),
                blank(self.minor),
                blank(self.patch),
                blank(self.patch_minor),
            ],
            Domain::Os => vec![
                self.family,
                self.major,
                self.minor,
                self.patch,
                self.patch_minor,
            ],
            Domain::Device => vec![self.family, self.brand, self.model],
        }
    }
}

const TEST_FILES: [(Domain, &str); 8] = [
    (Domain::UserAgent, "tests/test_ua.yaml"),
    (
        Domain::UserAgent,
        "test_resources/firefox_user_agent_strings.yaml",
    ),
    (Domain::UserAgent, "test_resources/pgts_browser_list.yaml"),
    (
        Domain::UserAgent,
        "test_resources/opera_mini_user_agent_strings.yaml",
    ),
    (
        Domain::UserAgent,
        "test_resources/podcasting_user_agent_strings.yaml",
    ),
    (Domain::Os, "tests/test_os.yaml"),
    (Domain::Os, "test_resources/additional_os_tests.yaml"),
    (Domain::Device, "tests/test_device.yaml"),
];

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Every string in uap-core's test files gets the file's expected answer,
/// and ua-parser's answer on the string, its upper-cased and its
/// lower-cased forms. uap-core stays out of this repository, so the run needs
/// `GRIPPO_UAP_CORE` set to a checkout, and says so where it is unset.
#[test]
#[ignore = "needs a uap-core checkout named by GRIPPO_UAP_CORE"]
fn by_hand_uap_core_test_files_agree() {
    let Some(dir) = std::env::var_os("GRIPPO_UAP_CORE") else {
        eprintln!("skipped: GRIPPO_UAP_CORE is unset");
        return;
    };
    let dir = Path::new(&dir);
    let yaml = read(dir, "regexes.yaml");
    let rules: Rules = serde_saphyr::from_str(&yaml).unwrap();
    let parser = UaParser::new(&rules).unwrap();
    let uap_rules: ua_parser::Regexes<'static> = serde_saphyr::from_str(&yaml).unwrap();
    let uap = ua_parser::Extractor::try_from(uap_rules).unwrap();
    let mut scratch = parser.scratch();
    let other = |domain: Domain| -> Fields {
        let mut f = vec![Some("Other".to_owned())];
        f.resize(if domain == Domain::Device { 3 } else { 5 }, None);
        f
    };
    let mut wrong: Vec<String> = Vec::new();
    // Per file: domain, strings, candidates and regex runs.
    let mut totals: Vec<(Domain, usize, usize, usize)> = Vec::new();
    for (domain, name) in TEST_FILES {
        let file: TestFile = serde_saphyr::from_str(&read(dir, name)).unwrap();
        let strings = file.test_cases.len();
        assert!(strings > 0, "{name} has no cases");
        let (mut candidates, mut runs) = (0, 0);
        for case in file.test_cases {
            let ua = case.user_agent_string.clone();
            let table = &mut scratch.tables[domain as usize];
            let won = parser.table(domain).first(&ua, table);
            candidates += table.candidates.len();
            runs += won.map_or(table.candidates.len(), |rule| {
                let at = table.candidates.iter().position(|&r| r as usize == rule);
                at.map_or(0, |k| k + 1)
            });
            let got = ours(&parser, domain, &ua, &mut scratch);
            let want = case.expected(domain);
            if got.clone().unwrap_or_else(|| other(domain)) != want {
                wrong.push(format!("{name}: {ua:?} got {got:?} want {want:?}"));
            }
            for variant in [ua.clone(), ua.to_uppercase(), ua.to_lowercase()] {
                let mine = ours(&parser, domain, &variant, &mut scratch);
                let oracle = theirs(&uap, domain, &variant);
                if mine != oracle {
                    wrong.push(format!(
                        "{name}: {variant:?} ours {mine:?} ua-parser {oracle:?}"
                    ));
                }
            }
        }
        totals.push((domain, strings, candidates, runs));
    }
    for domain in Domain::ALL.iter().copied() {
        let (strings, candidates, runs) = totals
            .iter()
            .filter(|t| t.0 == domain)
            .fold((0, 0, 0), |a, t| (a.0 + t.1, a.1 + t.2, a.2 + t.3));
        let table = parser.table(domain);
        #[allow(clippy::cast_precision_loss, reason = "counts far below 2^52")]
        let per = |v: usize| v as f64 / strings.max(1) as f64;
        println!(
            "uap-core {domain}: rules {} regex-tier {} always-tried {} signatures {} | strings {strings} candidates/string {:.2} runs/string {:.2}",
            table.rules.len(),
            parser.tier_counts(domain)[Tier::Regex],
            table.always.len(),
            table.set.len(),
            per(candidates),
            per(runs),
        );
    }
    let total: usize = totals.iter().map(|t| t.1).sum();
    assert_eq!(total, 31_327, "uap-core's test files changed size");
    let shown = &wrong[..wrong.len().min(20)];
    assert!(wrong.is_empty(), "{} of {total}: {shown:#?}", wrong.len());
}

/// Every user agent string of the corpus through grippo's reader and
/// ua-parser, both on uap-core's own rules: every domain's answer agrees.
#[test]
fn real_user_agents_agree_with_ua_parser() {
    use crate::sub::ua::shared_tests::corpus::{Join, Tally, for_each_record};
    let mut yaml = String::new();
    for_each_record("ua-rules", |r| {
        yaml = String::from_utf8_lossy(r.bytes).into_owned();
    });
    let rules: Rules = serde_saphyr::from_str(&yaml).unwrap();
    let parser = UaParser::new(&rules).unwrap();
    let uap_rules: ua_parser::Regexes<'static> = serde_saphyr::from_str(&yaml).unwrap();
    let uap = ua_parser::Extractor::try_from(uap_rules).unwrap();
    let mut scratch = parser.scratch();
    let mut tally = Tally::default();
    for_each_record("ua", |r| {
        let Ok(ua) = std::str::from_utf8(r.bytes) else {
            return;
        };
        for domain in Domain::ALL.iter().copied() {
            let Some(mine) = tally.caught("ua", r, || ours(&parser, domain, ua, &mut scratch))
            else {
                continue;
            };
            if domain == Domain::UserAgent {
                tally.count("ua", r, mine.is_some());
            }
            let oracle = theirs(&uap, domain, ua);
            if mine != oracle {
                tally.problem(
                    "ua",
                    r,
                    &format!("{domain}: ours {mine:?}, ua-parser {oracle:?}"),
                );
            }
        }
    });
    // The cost steps up where a joined input passes the backtracker's reach
    // (see `natural_user_agents_stay_inside_the_backtracker`), then grows in
    // proportion.
    tally.scale_from(8 * 1024);
    tally.scales_longest("ua", Join::SPACE, |input| {
        if let Ok(ua) = std::str::from_utf8(input) {
            for domain in Domain::ALL.iter().copied() {
                let _ = ours(&parser, domain, ua, &mut scratch);
            }
        }
    });
    tally.finish("ua");
}

/// The capture pass runs on a bounded backtracker while the input fits its
/// 256 KiB visited set (regex-automata's default, which the meta engine doesn't
/// expose). Beyond that the `PikeVM` runs about 170 times slower a byte. The
/// largest rule, user agent 51 with 3947 NFA states, reaches 530 bytes. Real
/// user agents stay under that.
#[test]
fn natural_user_agents_stay_inside_the_backtracker() {
    use crate::sub::ua::shared_tests::corpus::for_each_record;
    const VISITED_BITS: usize = 256 * 1024 * 8;
    let mut yaml = String::new();
    for_each_record("ua-rules", |r| {
        yaml = String::from_utf8_lossy(r.bytes).into_owned();
    });
    let rules: Rules = serde_saphyr::from_str(&yaml).unwrap();
    let patterns = rules
        .user_agent_parsers
        .iter()
        .map(|r| &r.regex)
        .chain(rules.os_parsers.iter().map(|r| &r.regex))
        .chain(rules.device_parsers.iter().map(|r| &r.regex));
    let states = patterns
        .map(|p| {
            let nfa = regex_automata::nfa::thompson::NFA::new(&super::literals::rewrite(p));
            nfa.unwrap().states().len()
        })
        .max()
        .unwrap();
    let reach = VISITED_BITS / states - 1;
    let mut longest = 0;
    for_each_record("ua", |r| longest = longest.max(r.bytes.len()));
    assert!(
        longest <= reach,
        "the longest real user agent, {longest} bytes, is past the {reach} bytes the backtracker reads"
    );
}

/// A thread that returns a scratch and exits leaves it where the next thread
/// can use it, so a quiet phase on another thread builds nothing.
#[test]
fn a_scratch_a_finished_thread_returned_serves_the_next_thread() {
    let p = UaParser::new(&hand_rules()).unwrap();
    let ua = "Mozilla/5.0 (Linux; Android 14; SM-A515F) Firefox/133.0";
    // Joined by hand: a scope's own wait ends before a thread's thread-locals
    // drop, so the owner may not read as exited yet.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _ = p.parse(ua);
            })
            .join()
            .unwrap();
    });
    assert_eq!(p.pool.made(), 1, "one lookup builds one scratch");
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                for _ in 0..200 {
                    let _ = p.parse(ua);
                }
            })
            .join()
            .unwrap();
    });
    assert_eq!(p.pool.made(), 1, "a quiet phase on another thread rebuilt");
}
