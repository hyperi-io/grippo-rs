// Project:   grippo
// File:      crates/grippo/src/sub/signature/signature/tests.rs
// Purpose:   Tests for signatures and signature sets
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use proptest::prelude::*;

use super::*;
use crate::sub::strmatch::strmatch::scan::dfa_estimate;

/// `|` count after a `CEF:` or `LEEF:` opener, which a real header has 7 or 5 of.
fn header_pipes(span: &[u8], at: usize) -> bool {
    span.get(at..)
        .is_some_and(|rest| memchr::memchr_iter(b'|', rest).nth(4).is_some())
}

/// A `%FAC-n-` tag: a digit severity after the facility.
fn severity_tag(span: &[u8], at: usize) -> bool {
    let rest = span.get(at + 1..).unwrap_or_default();
    let fac = rest.iter().take_while(|b| b.is_ascii_uppercase()).count();
    fac > 0 && rest.get(fac) == Some(&b'-') && rest.get(fac + 1).is_some_and(u8::is_ascii_digit)
}

const CEF: usize = 0;
const VENDOR_A: usize = 1;
const VENDOR_B: usize = 2;
const TAG_CATCH_ALL: usize = 3;
const KEY_SET: usize = 4;
const SYSLOG: usize = 5;

fn table() -> Vec<Signature> {
    vec![
        Signature::builder()
            .anchored(["CEF:", "LEEF:"])
            .verify(header_pipes)
            .priority(50)
            .build()
            .unwrap(),
        Signature::builder()
            .any_of(["%VNDA-"])
            .priority(40)
            .build()
            .unwrap(),
        // Has its own tag, and wins the IDs source A shares with it.
        Signature::builder()
            .any_of(["%VNDB-", "%VNDA-6-430"])
            .priority(45)
            .build()
            .unwrap(),
        Signature::builder()
            .any_of(["%"])
            .verify(severity_tag)
            .priority(10)
            .build()
            .unwrap(),
        Signature::builder()
            .all_of(["IN=", "OUT=", "SRC="])
            .priority(30)
            .build()
            .unwrap(),
        Signature::builder()
            .anchored(["<"])
            .specificity(Specificity::Generic)
            .priority(255)
            .build()
            .unwrap(),
        // Bounded, anchored-and-searched, and anchored-and-bounded signatures,
        // so the set's early exits are held to each signature's answer alone.
        Signature::builder()
            .any_of(["apikey"])
            .within(12)
            .specificity(Specificity::Generic)
            .build()
            .unwrap(),
        Signature::builder()
            .anchored(["CEF:"])
            .any_of(["OUT="])
            .specificity(Specificity::Generic)
            .build()
            .unwrap(),
        Signature::builder()
            .anchored(["<"])
            .all_of(["key", "SRC="])
            .within(20)
            .specificity(Specificity::Generic)
            .build()
            .unwrap(),
    ]
}

#[test]
fn best_names_the_winner() {
    let sigs = table();
    let set = SignatureSet::new(&sigs).unwrap();
    let mut scratch = set.scratch();
    let rows: &[(&str, &[u8], Option<usize>)] = &[
        (
            "cef header",
            b"CEF:0|Acme|Widget|1.0|100|x|5|src=1.2.3.4",
            Some(CEF),
        ),
        ("leef header", b"LEEF:2.0|Acme|Widget|1.0|100|", Some(CEF)),
        ("cef not at start", b"x CEF:0|a|b|c|d|e|f|", None),
        ("cef too few pipes", b"CEF:0|a|b", None),
        ("vendor a", b"%VNDA-6-302013: Built inbound", Some(VENDOR_A)),
        (
            "vendor b owns its tag",
            b"%VNDB-6-430003: x",
            Some(VENDOR_B),
        ),
        (
            "vendor b wins a shared id",
            b"%VNDA-6-430003: x",
            Some(VENDOR_B),
        ),
        (
            "catch-all tag",
            b"r: %SYS-5-CONFIG_I: Configured",
            Some(TAG_CATCH_ALL),
        ),
        ("a percent is not a tag", b"100% sure", None),
        (
            "key set needs every key",
            b"IN=eth0 OUT= SRC=1.2.3.4",
            Some(KEY_SET),
        ),
        ("key set missing one", b"IN=eth0 SRC=1.2.3.4", None),
        (
            "specific beats generic",
            b"<13>%SYS-5-X: y",
            Some(TAG_CATCH_ALL),
        ),
        ("generic alone", b"<13>plain line", Some(SYSLOG)),
        ("empty", b"", None),
    ];
    for (name, span, want) in rows {
        let got = set.best(span, &mut scratch).map(|m| m.index);
        assert_eq!(got, *want, "{name}");
    }
}

#[test]
fn a_verify_that_rejects_one_hit_still_sees_the_next() {
    let sig = Signature::builder()
        .any_of(["%"])
        .verify(severity_tag)
        .build()
        .unwrap();
    let span = b"50% then %LINK-3-UPDOWN";
    assert!(sig.may_match(span));
    let set = SignatureSet::new([&sig]).unwrap();
    let m = set.best(span, &mut set.scratch()).unwrap();
    assert_eq!(m.at, 9);
}

/// Accepts a hit at offset 1 and nowhere else.
fn only_at_one(_: &[u8], at: usize) -> bool {
    at == 1
}

fn never(_: &[u8], _: usize) -> bool {
    false
}

/// A frequent literal beside an absent one, with every verification refused
/// and no cap, searches the span once a literal: twice its length in all,
/// where a search repeated at every hit covers the span again each time.
#[test]
fn verifying_every_hit_of_a_frequent_literal_beside_an_absent_one_is_linear() {
    let sig = Signature::builder()
        .any_of(["a", "zzzzzzzz"])
        .verify(never)
        .verify_cap(None)
        .build()
        .unwrap();
    let span = "a".repeat(100_000);
    SEARCHED.set(0);
    assert!(!sig.may_match(span.as_bytes()));
    let searched = SEARCHED.get();
    assert!(
        searched <= 2 * span.len(),
        "{searched} bytes searched for a {} byte span",
        span.len()
    );
}

#[test]
fn overlapping_hits_and_the_verify_cap_agree_alone_and_in_a_set() {
    let overlap = Signature::builder()
        .any_of(["aa"])
        .verify(only_at_one)
        .build()
        .unwrap();
    let capped = Signature::builder()
        .any_of(["%"])
        .verify(never)
        .build()
        .unwrap();
    let uncapped = Signature::builder()
        .any_of(["%"])
        .verify(never)
        .verify_cap(None)
        .build()
        .unwrap();
    let two = Signature::builder()
        .any_of(["%"])
        .verify(never)
        .verify_cap(Some(2))
        .build()
        .unwrap();
    let zero = Signature::builder()
        .any_of(["%"])
        .verify(never)
        .verify_cap(Some(0))
        .build()
        .unwrap();
    let at_cap = "%".repeat(usize::from(MAX_VERIFY));
    let past_cap = "%".repeat(usize::from(MAX_VERIFY) + 1);
    let far_past = "%".repeat(300);
    let cases: [(&Signature, &str, bool); 10] = [
        (&zero, "%", true),
        (&overlap, "aaa", true),
        (&overlap, "aab", false),
        (&capped, &at_cap, false),
        (&capped, &past_cap, true),
        (&uncapped, &past_cap, false),
        (&uncapped, &far_past, false),
        (&two, "%%", false),
        (&two, "%%%", true),
        (&two, &past_cap, true),
    ];
    // Alone in a set a signature is searched for directly. Beside the
    // table's signatures the automaton finds it.
    let table = table();
    for (sig, span, want) in cases {
        assert_eq!(sig.may_match(span.as_bytes()), want, "{span}");
        let alone = SignatureSet::new([sig]).unwrap();
        let fired = alone.best(span.as_bytes(), &mut alone.scratch()).is_some();
        assert_eq!(fired, want, "{span} alone in a set");
        let crowd = SignatureSet::new(std::iter::once(sig).chain(&table)).unwrap();
        let mut fired = false;
        crowd.for_each_match(span.as_bytes(), &mut crowd.scratch(), |m| {
            fired |= m.index == 0;
        });
        assert_eq!(fired, want, "{span} in a crowded set");
    }
}

/// A signature, its spans, and the `(span, at)` of each hit it reports.
type HitCase<'a> = (&'a Signature, &'a [&'a [u8]], &'a [(usize, usize)]);

#[test]
fn every_hit_reports_each_firing_hit_with_its_span() {
    let opener = Signature::builder()
        .any_of(["CEF:", "LEEF:"])
        .every_hit(true)
        .build()
        .unwrap();
    let even = Signature::builder()
        .any_of(["%"])
        .verify(even_at)
        .verify_cap(None)
        .every_hit(true)
        .build()
        .unwrap();
    let needs_key = Signature::builder()
        .all_of(["key="])
        .any_of(["CEF:"])
        .every_hit(true)
        .build()
        .unwrap();
    let first_only = Signature::builder()
        .any_of(["CEF:", "LEEF:"])
        .build()
        .unwrap();
    let two = Signature::builder()
        .any_of(["%"])
        .verify(never)
        .verify_cap(Some(2))
        .every_hit(true)
        .build()
        .unwrap();
    let two_even = Signature::builder()
        .any_of(["%"])
        .verify(even_at)
        .verify_cap(Some(2))
        .every_hit(true)
        .build()
        .unwrap();
    // (signature, spans, (span, at) of each hit reported)
    let cases: [HitCase<'_>; 10] = [
        (
            &opener,
            &[b"x CEF:0| LEEF:1| CEF:"],
            &[(0, 2), (0, 9), (0, 17)],
        ),
        (&opener, &[b"no opener"], &[]),
        (&opener, &[b"CEF:", b"a LEEF:"], &[(0, 0), (1, 2)]),
        (&even, &[b"%%%%%"], &[(0, 0), (0, 2), (0, 4)]),
        (&even, &[b"x%x%", b"%%"], &[(1, 0)]),
        (&needs_key, &[b"CEF: CEF:", b"key="], &[(0, 0), (0, 5)]),
        (&needs_key, &[b"CEF: CEF:"], &[]),
        (&first_only, &[b"x CEF:0| LEEF:1|"], &[(0, 2)]),
        // Past the cap, each later hit fires unasked.
        (&two, &[b"%%%%"], &[(0, 2), (0, 3)]),
        // The cap counts refusals, so accepted hits leave the rest to be asked.
        (&two_even, &[b"%%%%"], &[(0, 0), (0, 2)]),
    ];
    let table = table();
    for (sig, spans, want) in cases {
        let alone = SignatureSet::new([sig]).unwrap();
        let crowd = SignatureSet::new(std::iter::once(sig).chain(&table)).unwrap();
        for (name, set) in [("alone", &alone), ("crowd", &crowd)] {
            let mut got = Vec::new();
            set.for_each_match_spans(spans, &mut set.scratch(), |m| {
                if m.index == 0 {
                    got.push((m.span, m.at));
                }
            });
            assert_eq!(got, want, "{spans:?} {name}");
            if let [span] = spans {
                let mut one = Vec::new();
                set.for_each_match(span, &mut set.scratch(), |m| {
                    if m.index == 0 {
                        one.push((m.span, m.at));
                    }
                });
                assert_eq!(one, want, "{span:?} {name} one span");
            }
        }
    }
}

#[test]
fn nested_literals_are_all_reported() {
    let short = Signature::builder().any_of(["key"]).build().unwrap();
    let long = Signature::builder().any_of(["apikey"]).build().unwrap();
    let set = SignatureSet::new([&short, &long]).unwrap();
    let mut hits = Vec::new();
    set.for_each_match(b"my apikey=1", &mut set.scratch(), |m| hits.push(m.index));
    assert_eq!(hits, [0, 1]);
}

#[test]
fn a_key_set_pools_across_spans_and_a_tag_names_its_span() {
    let key_set = Signature::builder()
        .all_of(["IN=", " SRC="])
        .build()
        .unwrap();
    let tag = Signature::builder().any_of(["Tag:"]).build().unwrap();
    let set = SignatureSet::new([&key_set, &tag]).unwrap();
    let spans: [&[u8]; 2] = [b"IN=eth0 OUT=", b" host Tag: SRC=1"];
    let mut hits = Vec::new();
    set.for_each_match_spans(&spans, &mut set.scratch(), |m| {
        hits.push((m.index, m.span, m.at));
    });
    assert_eq!(hits, [(0, 0, 0), (1, 1, 6)]);
    assert_eq!(matches_spans(&set, &[], &mut set.scratch()), []);
}

#[test]
fn a_literal_free_signature_is_flagged_and_never_fires_in_a_set() {
    let free = Signature::builder().build().unwrap();
    assert!(free.is_literal_free());
    assert!(free.may_match(b"anything"));
    let set = SignatureSet::new([&free]).unwrap();
    assert!(set.best(b"anything", &mut set.scratch()).is_none());
}

/// Accepts a span of two or more bytes whose first is 7.
fn starts_with_seven(span: &[u8], _: usize) -> bool {
    span.len() >= 2 && span[0] == 7
}

#[test]
fn a_checked_signature_rules_a_span_out_by_its_function_alone() {
    let checked = Signature::builder()
        .checked(starts_with_seven, 0)
        .build()
        .unwrap();
    assert!(checked.is_literal_free());
    for (span, want) in [
        (&[7_u8, 1][..], true),
        (&[7], false),
        (&[8, 1], false),
        (&[], false),
    ] {
        assert_eq!(checked.may_match(span), want, "{span:?}");
    }
    // A set can't scan for it, so it fires nowhere in one.
    let set = SignatureSet::new([&checked]).unwrap();
    assert!(set.best(&[7, 1], &mut set.scratch()).is_none());
}

/// Accepts a span no longer than the limit it is given.
fn within_limit(span: &[u8], limit: usize) -> bool {
    span.len() <= limit
}

#[test]
fn a_checked_signature_gives_its_function_the_limit_and_has_no_price() {
    let sig = Signature::builder()
        .checked(within_limit, 3)
        .build()
        .unwrap();
    for (span, want) in [(&b"abc"[..], true), (b"abcd", false), (b"", true)] {
        assert_eq!(sig.may_match(span), want, "{span:?}");
    }
    // The table doesn't price a check, so a plan never drops its gate on a
    // guess. A signature with no literal and no check costs nothing. The cost
    // table has no rows off x86_64.
    assert!(sig.cost().is_none());
    if let Some(free) = Signature::builder().build().unwrap().cost() {
        assert!(
            free.miss.ns(crate::sub::signature::cost::REFERENCE_BYTES) == 0.0,
            "{free:?}"
        );
    }
}

/// Accepts a span of two or more bytes.
fn longer_than_one(span: &[u8], _: usize) -> bool {
    span.len() > 1
}

/// A signature of one-byte anchors and no literal to search for is settled on
/// the span's first byte and its verify, as the anchors compared one by one
/// settle it, folded or not.
#[test]
fn one_byte_anchors_are_settled_by_the_first_byte_and_the_verify() {
    let anchors: [&[u8]; 4] = [b"a", b"Z", &[0x80], &[0xff]];
    for folded in [false, true] {
        for checked in [false, true] {
            let mut builder = Signature::builder()
                .anchored(anchors)
                .ascii_case_insensitive(folded);
            if checked {
                builder = builder.verify(longer_than_one);
            }
            let sig = builder.build().unwrap();
            assert!(!sig.may_match(b""), "folded {folded}, checked {checked}");
            for first in 0..=u8::MAX {
                let opens = anchors
                    .iter()
                    .any(|a| a[0] == first || (folded && a[0].eq_ignore_ascii_case(&first)));
                for span in [&[first][..], &[first, 0]] {
                    let want = opens && (!checked || span.len() > 1);
                    assert_eq!(
                        sig.may_match(span),
                        want,
                        "{span:x?}, folded {folded}, checked {checked}"
                    );
                }
            }
        }
    }
}

/// Whether `span` holds five `|` after its leading control sequences.
fn header_after_codes(span: &[u8], _: usize) -> bool {
    header_pipes(crate::sub::core::terminal::after_codes(span), 0)
}

/// A signature built `after_codes` is anchored past leading control sequences
/// alone, in a set, over several spans and through `marks` and `could_fire`,
/// and one that isn't, or whose literal is not what follows, is not.
#[test]
fn a_coded_signature_is_anchored_after_leading_control_sequences() {
    let leef = |coded| {
        Signature::builder()
            .anchored(["LEEF:"])
            .after_codes(coded)
            .verify(header_after_codes)
            .build()
            .unwrap()
    };
    let brace = Signature::builder()
        .anchored(["{"])
        .after_codes(true)
        .build()
        .unwrap();
    let sigs = [leef(true), leef(false), brace];
    let set = SignatureSet::new(&sigs).unwrap();
    let mut scratch = set.scratch();
    let head = "LEEF:1.0|a|b|c|d|x=1";
    // Each signature's answer: the coded LEEF one, the plain one, the brace.
    let cases: [(String, [bool; 3]); 12] = [
        (head.to_owned(), [true, true, false]),
        (format!("\x1b[32m{head}"), [true, false, false]),
        (
            format!("\x1b[01;31m\x1b[K{head}\x1b[0m"),
            [true, false, false],
        ),
        (format!("\x1b[1m\x1b[2m\x1b[3m{head}"), [true, false, false]),
        (format!("\x1b[32m {head}"), [false; 3]),
        (format!("\x1b[32{head}"), [false; 3]),
        (format!("\x1b[32 {head}"), [false; 3]),
        (format!("\x1b{head}"), [false; 3]),
        ("\x1b[32mLEEF:1.0|a|b".to_owned(), [false; 3]),
        ("\x1b[32m{\"a\":1}".to_owned(), [false, false, true]),
        ("{\"a\":1}".to_owned(), [false, false, true]),
        ("\x1b[0m".to_owned(), [false; 3]),
    ];
    for (span, want) in &cases {
        let span = span.as_bytes();
        let at = String::from_utf8_lossy(span);
        let alone: Vec<bool> = sigs.iter().map(|s| s.may_match(span)).collect();
        assert_eq!(alone, *want, "may_match: {at:?}");
        let fired = |found: Vec<SignatureMatch>| {
            let mut got = [false; 3];
            for m in &found {
                got[m.index] = true;
            }
            got
        };
        assert_eq!(
            fired(matches(&set, span, &mut scratch)),
            *want,
            "set: {at:?}"
        );
        let spans: [&[u8]; 2] = [b"zzz", span];
        assert_eq!(
            fired(matches_spans(&set, &spans, &mut scratch)),
            *want,
            "spans: {at:?}"
        );
        let rest = crate::sub::core::terminal::after_codes(span);
        let opens = rest.starts_with(b"LEEF:") || rest.starts_with(b"{");
        assert_eq!(set.could_fire(span), opens, "could_fire: {at:?}");
    }
    assert!(sigs[0].marks(b"\x1b[32mLEEF:1.0"));
    assert!(sigs[0].marks(b"\x1b[32mLEEF:"));
    assert!(!sigs[0].marks(b"\x1b[32mLEE"));
    assert!(!sigs[1].marks(b"\x1b[32mLEEF:"));
    assert!(sigs[2].marks(b"\x1b[32m{"));
}

/// Whether `span` holds five `|` after the control sequences in its first
/// 16 KiB.
fn header_after_capped_codes(span: &[u8], _: usize) -> bool {
    header_pipes(crate::sub::core::terminal::after_codes_capped(span), 0)
}

/// A signature that skips every leading control sequence anchors past any
/// number of them, and one built `after_codes_capped` anchors past those in the
/// first 16 KiB only, alone, in a set, over several spans and through
/// `marks` and `could_fire`. The two sit in one set without changing each
/// other's answer.
#[test]
fn a_capped_coded_signature_skips_at_most_the_cap_and_an_uncapped_one_every_code() {
    let any = Signature::builder()
        .anchored(["LEEF:"])
        .after_codes(true)
        .verify(header_after_codes)
        .build()
        .unwrap();
    let capped = Signature::builder()
        .anchored(["LEEF:"])
        .after_codes_capped()
        .verify(header_after_capped_codes)
        .build()
        .unwrap();
    let sigs = [any, capped];
    let set = SignatureSet::new(&sigs).unwrap();
    let alone = |sig: usize| SignatureSet::new([&sigs[sig]]).unwrap();
    let mut scratch = set.scratch();
    let head = "LEEF:1.0|a|b|c|d|x=1";
    // Codes of 4 bytes, up to the cap, one over it and three times it.
    let cap = crate::sub::core::terminal::HEADER_MAX / 4;
    for (codes, capped_ok) in [
        (cap - 1, true),
        (cap, true),
        (cap + 1, false),
        (3 * cap, false),
    ] {
        let span = format!("{}{head}", "\x1b[1m".repeat(codes));
        let span = span.as_bytes();
        let want = [true, capped_ok];
        let at = format!("{codes} codes, {} bytes", codes * 4);
        let fired = |found: Vec<SignatureMatch>| {
            let mut got = [false; 2];
            for m in &found {
                got[m.index] = true;
            }
            got
        };
        let each: Vec<bool> = sigs.iter().map(|s| s.may_match(span)).collect();
        assert_eq!(each, want, "may_match: {at}");
        assert_eq!(fired(matches(&set, span, &mut scratch)), want, "set: {at}");
        let spans: [&[u8]; 2] = [b"zzz", span];
        assert_eq!(
            fired(matches_spans(&set, &spans, &mut scratch)),
            want,
            "spans: {at}"
        );
        for (i, want) in want.into_iter().enumerate() {
            let one = alone(i);
            let mut scratch = one.scratch();
            assert_eq!(
                !matches(&one, span, &mut scratch).is_empty(),
                want,
                "alone {i}: {at}"
            );
            assert_eq!(one.could_fire(span), want, "could_fire {i}: {at}");
            assert_eq!(sigs[i].marks(span), want, "marks {i}: {at}");
        }
        assert!(set.could_fire(span), "could_fire: {at}");
    }
}

/// Accepts a hit at offset 4 and nowhere else.
fn only_at_four(_: &[u8], at: usize) -> bool {
    at == 4
}

/// A signature fires on the `any_of` hit that ends first, the longer of two
/// that end together, alone as in a crowd: which literal is listed first, and
/// what else the set holds, change nothing.
#[test]
fn the_trigger_offset_is_the_first_hit_to_end_alone_and_in_a_set() {
    let sig = |literals: &[&str], verify: Option<Verify>| {
        let builder = Signature::builder().any_of(literals);
        match verify {
            Some(v) => builder.verify(v),
            None => builder,
        }
        .build()
        .unwrap()
    };
    let cases: [(Signature, &[u8], Option<usize>); 8] = [
        (sig(&["BBB", "AAA"], None), b"AAA BBB", Some(0)),
        (sig(&["AAA", "BBB"], None), b"AAA BBB", Some(0)),
        (sig(&["BBB", "AAA"], None), b"BBB AAA", Some(0)),
        (sig(&["AAA", "BBB"], None), b"BBB AAA", Some(0)),
        // Both end at 2: the longer starts first.
        (sig(&["B", "AB"], None), b"AB", Some(0)),
        (sig(&["AB", "B"], None), b"AB", Some(0)),
        // The first hit is refused, so the one that ends next fires.
        (
            sig(&["BBB", "AAA"], Some(only_at_four)),
            b"AAA BBB",
            Some(4),
        ),
        (sig(&["AAA", "BBB"], Some(only_at_four)), b"AAA CCC", None),
    ];
    let crowd_of = |sig: &Signature| {
        let filler: Vec<Signature> = (0..=DIRECT_LITERALS)
            .map(|i| {
                Signature::builder()
                    .any_of([format!("filler{i}")])
                    .build()
                    .unwrap()
            })
            .collect();
        SignatureSet::new(std::iter::once(sig).chain(&filler)).unwrap()
    };
    for (sig, span, want) in cases {
        let at_in = |set: &SignatureSet| {
            let mut at = None;
            set.for_each_match(span, &mut set.scratch(), |m| {
                if m.index == 0 {
                    at = Some(m.at);
                }
            });
            at
        };
        let text = String::from_utf8_lossy(span);
        assert_eq!(sig.may_match(span), want.is_some(), "{text}");
        assert_eq!(
            at_in(&SignatureSet::new([&sig]).unwrap()),
            want,
            "{text} alone"
        );
        assert_eq!(at_in(&crowd_of(&sig)), want, "{text} in a crowd");
    }
}

#[test]
fn a_dfa_is_sized_before_it_is_built() {
    let (abc, folded): (&[&[u8]], &[&[u8]]) = (&[b"abc"], &[b"abc", b"ABC"]);
    // Four states, and five byte classes in a row of eight 4-byte ids.
    assert_eq!(dfa_estimate(abc, false), 4 * 8 * 4);
    assert_eq!(dfa_estimate(folded, false), 7 * 16 * 4);
    // Folded, the two are one path in the trie.
    assert_eq!(dfa_estimate(folded, true), 4 * 16 * 4);
    let long: Vec<Vec<u8>> = (0..3_u8)
        .map(|k| {
            (0..4_000_u32)
                .map(|i| u8::try_from(i % 251).unwrap() + k)
                .collect()
        })
        .collect();
    let refs: Vec<&[u8]> = long.iter().map(Vec::as_slice).collect();
    assert!(dfa_estimate(&refs, false) > DFA_BYTES);
    let sig = Signature::builder().any_of(&long).build().unwrap();
    let set = SignatureSet::new([&sig]).unwrap();
    assert!(
        set.automata[0]
            .as_ref()
            .is_some_and(|scan| scan.automaton_kind() != Some(AhoCorasickKind::DFA))
    );
    assert!(set.best(&long[1], &mut set.scratch()).is_some());
    // Many short literals take one, and a smaller limit doesn't.
    let many: Vec<Signature> = (0..=1_024)
        .map(|i| {
            Signature::builder()
                .any_of([format!("<{i}>")])
                .build()
                .unwrap()
        })
        .collect();
    let kind = |set: &SignatureSet, k: usize| {
        let scan = set.automata[k].as_ref()?;
        scan.automaton_kind()
    };
    let set = SignatureSet::new(&many).unwrap();
    assert_eq!(kind(&set, 0), Some(AhoCorasickKind::DFA));
    let found = set.best(b"x <1024> y", &mut set.scratch());
    assert_eq!(found.map(|m| m.index), Some(1_024));
    let capped = SignatureSet::prefilter(&many, 64 << 10).unwrap();
    assert_ne!(kind(&capped, 1), Some(AhoCorasickKind::DFA));
}

#[test]
fn bad_signatures_are_refused() {
    assert!(matches!(
        Signature::builder().any_of([""]).build(),
        Err(SignatureError::EmptyLiteral)
    ));
    // A verify runs at a literal's hit, so a signature with none can't take one.
    assert!(matches!(
        Signature::builder().verify(never).build(),
        Err(SignatureError::VerifyWithoutLiteral)
    ));
    assert!(
        Signature::builder()
            .anchored(["CEF:"])
            .verify(never)
            .build()
            .is_ok()
    );
    let checked = Signature::builder().checked(within_limit, 3);
    assert!(matches!(
        checked.clone().anchored(["a"]).build(),
        Err(SignatureError::CheckedWithLiteral)
    ));
    // The later of the two is the one kept.
    assert!(
        checked
            .clone()
            .verify(never)
            .anchored(["a"])
            .build()
            .is_ok()
    );
    assert!(matches!(
        checked.verify(never).build(),
        Err(SignatureError::VerifyWithoutLiteral)
    ));
    let many: Vec<String> = (0..=MAX_ALL_OF).map(|i| format!("k{i}=")).collect();
    assert!(matches!(
        Signature::builder().all_of(&many).build(),
        Err(SignatureError::TooManyAllOf { got: 65, max: 64 })
    ));
    let exact: Vec<String> = (0..MAX_ALL_OF).map(|i| format!("k{i}=")).collect();
    let sig = Signature::builder().all_of(&exact).build().unwrap();
    let span = exact.concat();
    assert!(sig.may_match(span.as_bytes()));
    let set = SignatureSet::new([&sig]).unwrap();
    assert!(set.best(span.as_bytes(), &mut set.scratch()).is_some());
}

#[test]
fn scratch_from_another_set_is_resized() {
    let sigs = table();
    let set = SignatureSet::new(&sigs).unwrap();
    let mut small = SignatureSet::new(&sigs[..1]).unwrap().scratch();
    assert_eq!(
        set.best(b"IN=a OUT=b SRC=c", &mut small).map(|m| m.index),
        Some(KEY_SET)
    );
}

#[test]
fn a_set_reports_in_input_order_either_side_of_the_bitset_and_after_a_panic() {
    for n in [3, BITSET_MAX, BITSET_MAX + 1] {
        let tag = |i: usize| format!("<{i}>");
        let sigs: Vec<Signature> = (0..n)
            .map(|i| Signature::builder().any_of([tag(i)]).build().unwrap())
            .collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let picks = [n - 1, 2, 0, n / 2, 1];
        let span: String = picks.iter().map(|&i| tag(i)).collect();
        let mut want = picks.to_vec();
        want.sort_unstable();
        want.dedup();
        let mut scratch = set.scratch();
        let index =
            |got: Vec<SignatureMatch>| -> Vec<usize> { got.iter().map(|m| m.index).collect() };
        assert_eq!(
            index(matches(&set, span.as_bytes(), &mut scratch)),
            want,
            "{n}"
        );
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            set.for_each_match(span.as_bytes(), &mut scratch, |_| {
                panic!("stop at the first")
            });
        }));
        assert!(stopped.is_err(), "{n}");
        // What the panic left unread is never reported by the next scan.
        assert_eq!(index(matches(&set, b"<1>", &mut scratch)), [1], "{n}");
        assert_eq!(
            index(matches(&set, span.as_bytes(), &mut scratch)),
            want,
            "{n}"
        );
    }
}

#[test]
fn within_bounds_where_a_searched_literal_may_sit() {
    let sig = Signature::builder()
        .any_of([" stdout F "])
        .within(16)
        .build()
        .unwrap();
    let set = SignatureSet::new([&sig]).unwrap();
    let cases: [(&[u8], bool); 4] = [
        (b"12:00 stdout F x", true),
        (b"12:00:00 stdout F x", false),
        (b"a line with the marker far along it stdout F x", false),
        (b"", false),
    ];
    for (span, want) in cases {
        let mut fired = false;
        set.for_each_match(span, &mut set.scratch(), |_| fired = true);
        assert_eq!(
            sig.may_match(span),
            want,
            "{}",
            String::from_utf8_lossy(span)
        );
        assert_eq!(fired, want, "{}", String::from_utf8_lossy(span));
    }
}

/// Spans built from the table's own literals, so hits are common.
fn span_strategy() -> impl Strategy<Value = Vec<u8>> {
    let pieces = prop::sample::select(vec![
        "CEF:", "LEEF:", "|", "%VNDA-", "%VNDB-", "6-430", "%", "%%%", "SYS", "-5-", "IN=", "OUT=",
        "SRC=", "<", "13>", " ", "x", "key", "apikey",
    ]);
    prop::collection::vec(pieces, 0..24).prop_map(|p| p.concat().into_bytes())
}

#[test]
fn a_short_span_is_ruled_out_unless_it_starts_with_a_whole_anchor() {
    let anchored = Signature::builder()
        .anchored(["Jan ", "<"])
        .build()
        .unwrap();
    let free = Signature::builder()
        .all_of(["0123456789abcdef"])
        .build()
        .unwrap();
    let set = SignatureSet::new(&[anchored, free]).unwrap();
    for (span, could) in [
        (&b"Jan 15"[..], true),
        (b"Jan ", true),
        (b"<34>", true),
        (b"Jane", false),
        (b"Jan", false),
        (b"J", false),
        (b"", false),
        (b"0123456789abcdefg", true),
    ] {
        assert_eq!(
            set.could_fire(span),
            could,
            "{:?}",
            String::from_utf8_lossy(span)
        );
    }
}

/// Accepts a hit on an upper-case byte, to show a folded signature's verify
/// reads the span as given.
fn upper_at(span: &[u8], at: usize) -> bool {
    span.get(at).is_some_and(u8::is_ascii_uppercase)
}

fn matches(set: &SignatureSet, span: &[u8], scratch: &mut SignatureScratch) -> Vec<SignatureMatch> {
    let mut out = Vec::new();
    set.for_each_match(span, scratch, |m| out.push(m));
    out
}

fn matches_spans(
    set: &SignatureSet,
    spans: &[&[u8]],
    scratch: &mut SignatureScratch,
) -> Vec<SignatureMatch> {
    let mut out = Vec::new();
    set.for_each_match_spans(spans, scratch, |m| out.push(m));
    out
}

#[test]
fn folded_signatures_fold_ascii_case_and_nothing_else() {
    let folded = |b: SignatureBuilder| b.ascii_case_insensitive(true).build().unwrap();
    let cef = folded(Signature::builder().anchored(["cef:"]).verify(header_pipes));
    let model = folded(Signature::builder().all_of(["SM-", "Build"]));
    let kelvin = folded(Signature::builder().any_of(["k"]));
    let accent = folded(Signature::builder().any_of(["\u{e9}t\u{e9}"]));
    let upper = folded(Signature::builder().any_of(["x"]).verify(upper_at));
    let exact = Signature::builder().any_of(["Build"]).build().unwrap();
    // (signature, span, where it fires)
    let rows: [(&Signature, &str, Option<usize>); 16] = [
        (&cef, "CEF:0|a|b|c|d|e|f|", Some(0)),
        (&cef, "Cef:0|a|b|c|d|e|f|", Some(0)),
        (&cef, "CEF:0|a|b", None),
        (&cef, "xCEF:0|a|b|c|d|e|f|", None),
        (&cef, "CE", None),
        (&model, "Linux; SM-G960F BUILD/R16NW", Some(0)),
        (&model, "linux; sm-g960f build/r16nw", Some(0)),
        (&model, "Linux; SM-G960F", None),
        (&model, "", None),
        (&kelvin, "OK", Some(1)),
        (&kelvin, "\u{212a}", None),
        (&accent, "\u{e9}T\u{e9}", Some(0)),
        (&accent, "\u{c9}t\u{c9}", None),
        (&upper, "x X", Some(2)),
        (&exact, "build", None),
        (&exact, "Build", Some(0)),
    ];
    let table = table();
    for (sig, span, want) in rows {
        let span = span.as_bytes();
        let label = String::from_utf8_lossy(span);
        assert_eq!(sig.may_match(span), want.is_some(), "{label} alone");
        // Alone, the set searches for each literal. Beside the table's 8
        // literals, the automaton finds them.
        let alone = SignatureSet::new([sig]).unwrap();
        let crowd = SignatureSet::new(std::iter::once(sig).chain(&table)).unwrap();
        for (name, set) in [("alone", alone), ("crowd", crowd)] {
            let got = matches(&set, span, &mut set.scratch());
            let at = got.iter().find(|m| m.index == 0).map(|m| m.at);
            assert_eq!(at, want, "{label} {name}");
        }
    }
    let set = SignatureSet::new([&cef]).unwrap();
    for (span, could) in [(&b"CEF:"[..], true), (b"cef:", true), (b"CE", false)] {
        assert_eq!(set.could_fire(span), could, "{span:?}");
    }
}

#[test]
fn a_scratch_past_its_last_epoch_still_answers() {
    let mut sigs = table();
    sigs.push(Signature::builder().any_of(["zz"]).build().unwrap());
    let set = SignatureSet::new(&sigs).unwrap();
    let spans: [&[u8]; 4] = [
        b"IN=a OUT=b SRC=c",
        b"CEF:0|a|b|c|d|e|OUT=|",
        b"IN=a OUT=b SRC=c",
        b"<13>key SRC=1",
    ];
    // Marks left at epoch 1 must not read as current when the count wraps
    // round to it.
    let mut worn = set.scratch();
    let _ = matches(&set, spans[0], &mut worn);
    let _ = matches_spans(&set, &spans, &mut worn);
    worn.epoch = u32::MAX - 1;
    // A two-span call wraps the span count part way through.
    worn.span_epoch = u32::MAX - 2;
    for span in spans {
        let want = matches(&set, span, &mut set.scratch());
        assert!(!want.is_empty(), "{}", String::from_utf8_lossy(span));
        assert_eq!(matches(&set, span, &mut worn), want);
        let pair = [span, &b"<13>"[..]];
        let want = matches_spans(&set, &pair, &mut set.scratch());
        assert_eq!(matches_spans(&set, &pair, &mut worn), want);
    }
}

/// Checks that read no letter, so a folded signature over a span and its
/// lower-case copy over the lower-cased span see the same answers.
fn even_at(_: &[u8], at: usize) -> bool {
    at.is_multiple_of(2)
}

fn after_digit(span: &[u8], at: usize) -> bool {
    at.checked_sub(1)
        .and_then(|i| span.get(i))
        .is_some_and(u8::is_ascii_digit)
}

const VERIFIES: [Verify; 4] = [only_at_one, never, even_at, after_digit];

/// A plain set walk: every use of a literal at every hit, an `all_of`
/// bitmask per signature, and every touched signature sorted at the end.
/// The set's walk is held to its answers.
struct OldSet<'a> {
    sigs: &'a [Signature],
    ac: Option<AhoCorasick>,
    /// Per literal: the signature, and its `all_of` bit or `None` for `any_of`.
    uses: Vec<Vec<(usize, Option<u64>)>>,
    free: Vec<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
struct OldProgress {
    touched: bool,
    anchored: bool,
    all: u64,
    trigger: Option<usize>,
    refused: u8,
    settled: bool,
}

impl<'a> OldSet<'a> {
    fn new(sigs: &'a [Signature]) -> Self {
        let mut literals: Vec<&[u8]> = Vec::new();
        let mut uses: Vec<Vec<(usize, Option<u64>)>> = Vec::new();
        let mut add = |literal: &'a [u8], u| {
            if let Some(id) = literals.iter().position(|l| *l == literal) {
                uses[id].push(u);
            } else {
                literals.push(literal);
                uses.push(vec![u]);
            }
        };
        for (i, s) in sigs.iter().enumerate() {
            for (bit, f) in s.all_of.iter().enumerate() {
                add(f.bytes(), (i, Some(1 << bit)));
            }
            for f in &s.any_of {
                add(f.bytes(), (i, None));
            }
        }
        let ac = (!literals.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .build(&literals)
                .unwrap()
        });
        let free = (0..sigs.len())
            .filter(|&i| sigs[i].anchored.is_empty() && sigs[i].searched_len() > 0)
            .collect();
        Self {
            sigs,
            ac,
            uses,
            free,
        }
    }

    fn matches(&self, span: &[u8]) -> Vec<SignatureMatch> {
        let reach = |s: &Signature| {
            if s.searched_len() > 0 {
                s.within.unwrap_or(usize::MAX)
            } else {
                0
            }
        };
        let mut p = vec![OldProgress::default(); self.sigs.len()];
        let mut touched = Vec::new();
        let mut read = self
            .free
            .iter()
            .map(|&i| reach(&self.sigs[i]))
            .max()
            .unwrap_or(0);
        let mut literals: usize = self.free.iter().map(|&i| self.sigs[i].searched_len()).sum();
        for (i, s) in self.sigs.iter().enumerate() {
            if s.anchored.iter().any(|a| span.starts_with(a)) {
                touched.push(i);
                p[i].touched = true;
                p[i].anchored = true;
                literals += s.searched_len();
                read = read.max(reach(s));
            }
        }
        if literals <= DIRECT_LITERALS {
            let anchored = touched.len();
            touched.extend_from_slice(&self.free);
            for (k, &i) in touched.iter().enumerate() {
                if k < anchored && reach(&self.sigs[i]) == 0 {
                    continue;
                }
                p[i].touched = true;
                p[i].settled = true;
                p[i].trigger = self.sigs[i].searched(span, &mut KeyEscape::default());
            }
        } else if let Some(ac) = &self.ac
            && read > 0
        {
            for hit in ac.find_overlapping_iter(&span[..span.len().min(read)]) {
                for &(i, bit) in &self.uses[hit.pattern().as_usize()] {
                    let s = &self.sigs[i];
                    if hit.end() > s.within.unwrap_or(usize::MAX) {
                        continue;
                    }
                    if !p[i].touched {
                        p[i].touched = true;
                        touched.push(i);
                    }
                    match bit {
                        Some(bit) => p[i].all |= bit,
                        None if p[i].trigger.is_some() => {}
                        None => {
                            if p[i].refused == MAX_VERIFY
                                || s.verify.is_none_or(|v| v(span, hit.start()))
                            {
                                p[i].trigger = Some(hit.start());
                            } else {
                                p[i].refused += 1;
                            }
                        }
                    }
                }
            }
        }
        touched.sort_unstable();
        let mut out = Vec::new();
        for i in touched {
            let (q, s) = (p[i], &self.sigs[i]);
            let full = match s.all_of.len() {
                0 => 0,
                MAX_ALL_OF => u64::MAX,
                n => (1 << n) - 1,
            };
            let at = if q.settled || !s.any_of.is_empty() {
                q.trigger
            } else {
                s.verify.is_none_or(|v| v(span, 0)).then_some(0)
            };
            if let Some(at) = at
                && (s.anchored.is_empty() || q.anchored)
                && (q.settled || q.all == full)
            {
                out.push(SignatureMatch {
                    index: i,
                    at,
                    span: 0,
                });
            }
        }
        out
    }
}

/// Anchored, `all_of` and `any_of` literals drawn from a few short ones that
/// overlap and nest, an optional verify and an optional `within`.
type Spec = (
    Vec<&'static str>,
    Vec<&'static str>,
    Vec<&'static str>,
    Option<usize>,
    Option<usize>,
);

fn spec_strategy() -> impl Strategy<Value = Spec> {
    let literal = || {
        prop::sample::select(vec![
            "a", "b", "ab", "ba", "aa", "abc", "Ab", "%", "%a", "x", "1", "a1", "k",
        ])
    };
    (
        prop::collection::vec(literal(), 0..2),
        prop::collection::vec(literal(), 0..4),
        prop::collection::vec(literal(), 0..4),
        prop::option::of(0..VERIFIES.len()),
        prop::option::of(0..24_usize),
    )
}

fn build_spec(spec: &Spec, folded: bool, lower: bool) -> Signature {
    let case = |l: &&str| {
        if lower {
            l.to_ascii_lowercase()
        } else {
            (*l).to_string()
        }
    };
    let (anchored, all_of, any_of, verify, within) = spec;
    let mut b = Signature::builder()
        .anchored(anchored.iter().map(case))
        .all_of(all_of.iter().map(case))
        .any_of(any_of.iter().map(case))
        .ascii_case_insensitive(folded);
    // A verify runs at a literal's hit, so a signature with none takes none.
    let literals = !anchored.is_empty() || !all_of.is_empty() || !any_of.is_empty();
    if let Some(v) = verify
        && literals
    {
        b = b.verify(VERIFIES[*v]);
    }
    if let Some(n) = within {
        b = b.within(*n);
    }
    b.build().unwrap()
}

/// Mixed-case spans from the literals' own letters, so hits repeat and
/// overlap, with bytes past ASCII that ASCII folding leaves alone.
fn mixed_span() -> impl Strategy<Value = Vec<u8>> {
    let pieces = prop::sample::select(vec![
        "a", "A", "b", "B", "ab", "AB", "aB", "%", "1", "x", "X", " ", "c", "K", "\u{212a}",
        "\u{e9}",
    ]);
    prop::collection::vec(pieces, 0..30).prop_map(|p| p.concat().into_bytes())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn the_walk_gives_the_old_walks_matches(
        specs in prop::collection::vec(spec_strategy(), 1..16),
        spans in prop::collection::vec(mixed_span(), 1..4),
    ) {
        let sigs: Vec<Signature> = specs.iter().map(|s| build_spec(s, false, false)).collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let old = OldSet::new(&sigs);
        // One scratch across spans, as a caller reuses it.
        let mut scratch = set.scratch();
        for span in &spans {
            prop_assert_eq!(matches(&set, span, &mut scratch), old.matches(span));
        }
    }

    #[test]
    fn a_folded_set_is_the_old_walk_over_lower_case(
        specs in prop::collection::vec(spec_strategy(), 1..16),
        spans in prop::collection::vec(mixed_span(), 1..4),
    ) {
        let folded: Vec<Signature> = specs.iter().map(|s| build_spec(s, true, false)).collect();
        let lower: Vec<Signature> = specs.iter().map(|s| build_spec(s, false, true)).collect();
        let set = SignatureSet::new(&folded).unwrap();
        let old = OldSet::new(&lower);
        let mut scratch = set.scratch();
        for span in &spans {
            let low = span.to_ascii_lowercase();
            prop_assert_eq!(matches(&set, span, &mut scratch), old.matches(&low));
            for (i, (f, l)) in folded.iter().zip(&lower).enumerate() {
                prop_assert_eq!(f.may_match(span), l.may_match(&low), "signature {}", i);
            }
        }
    }

    #[test]
    fn a_mixed_set_agrees_with_each_signature_alone(
        specs in prop::collection::vec((spec_strategy(), any::<bool>()), 1..16),
        span in mixed_span(),
    ) {
        let sigs: Vec<Signature> = specs.iter().map(|(s, f)| build_spec(s, *f, false)).collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let mut fired = vec![false; sigs.len()];
        set.for_each_match(&span, &mut set.scratch(), |m| fired[m.index] = true);
        for (i, sig) in sigs.iter().enumerate() {
            let want = !sig.is_literal_free() && sig.may_match(&span);
            prop_assert_eq!(fired[i], want, "signature {}", i);
        }
        prop_assert!(set.could_fire(&span) || !fired.contains(&true));
    }

    #[test]
    fn a_prefilter_set_fires_no_less_than_the_exact_set_and_no_more_than_a_folded_one(
        specs in prop::collection::vec((spec_strategy(), any::<bool>()), 1..16),
        spans in prop::collection::vec(mixed_span(), 1..4),
    ) {
        let sigs: Vec<Signature> = specs.iter().map(|(s, f)| build_spec(s, *f, false)).collect();
        let folded: Vec<Signature> = specs.iter().map(|(s, _)| build_spec(s, true, false)).collect();
        let (exact, wide) = (SignatureSet::new(&sigs).unwrap(), SignatureSet::new(&folded).unwrap());
        // A cap of 0 keeps the automaton an NFA, and no cap makes it a DFA.
        let pres = [0, usize::MAX].map(|cap| SignatureSet::prefilter(&sigs, cap).unwrap());
        let fired = |set: &SignatureSet, spans: &[&[u8]], s: &mut SignatureScratch| -> Vec<usize> {
            matches_spans(set, spans, s).iter().map(|m| m.index).collect()
        };
        let mut sets: Vec<Vec<&[u8]>> = spans.iter().map(|s| vec![s.as_slice()]).collect();
        sets.push(spans.iter().map(Vec::as_slice).collect());
        for (group, pre) in sets.iter().flat_map(|g| pres.iter().map(move |p| (g, p))) {
            let got = fired(pre, group, &mut pre.scratch());
            prop_assert!(got.is_sorted(), "{:?}", got);
            for i in fired(&exact, group, &mut exact.scratch()) {
                prop_assert!(got.contains(&i), "exact {} missing from {:?}", i, got);
            }
            let most = fired(&wide, group, &mut wide.scratch());
            for i in &got {
                prop_assert!(most.contains(i), "{} past the folded set's {:?}", i, most);
            }
        }
    }
}

proptest! {
    #[test]
    fn a_set_agrees_with_each_signature_alone(span in span_strategy()) {
        let sigs = table();
        let set = SignatureSet::new(&sigs).unwrap();
        let mut fired = vec![false; sigs.len()];
        set.for_each_match(&span, &mut set.scratch(), |m| fired[m.index] = true);
        for (i, sig) in sigs.iter().enumerate() {
            prop_assert_eq!(fired[i], sig.may_match(&span), "signature {}", i);
        }
        // A span the quick check rules out fires nothing, here and cut short.
        for cut in [span.len(), span.len().min(3), 0] {
            let short = &span[..cut];
            if !set.could_fire(short) {
                set.for_each_match(short, &mut set.scratch(), |m| {
                    panic!("signature {} fired on a span ruled out", m.index);
                });
            }
        }
        // Small sets search for each literal themselves: every pair, in
        // both orders, against each signature alone.
        for (i, a) in sigs.iter().enumerate() {
            let b = &sigs[(i + 1) % sigs.len()];
            for pair in [[a, b], [b, a]] {
                let set = SignatureSet::new(pair).unwrap();
                let mut fired = [false; 2];
                set.for_each_match(&span, &mut set.scratch(), |m| fired[m.index] = true);
                prop_assert_eq!(fired[0], pair[0].may_match(&span), "pair {} first", i);
                prop_assert_eq!(fired[1], pair[1].may_match(&span), "pair {} second", i);
            }
        }
    }
}

/// `h` at `p` matches `pattern`, where `d` is an ASCII digit and any other
/// byte stands for itself.
fn shape(h: &[u8], p: usize, pattern: &[u8]) -> bool {
    h.get(p..p + pattern.len()).is_some_and(|w| {
        w.iter().zip(pattern).all(|(&b, &want)| {
            if want == b'd' {
                b.is_ascii_digit()
            } else {
                b == want
            }
        })
    })
}

fn run_of(h: &[u8], p: usize, keep: fn(u8) -> bool) -> usize {
    h.get(p..)
        .map_or(0, |rest| rest.iter().take_while(|&&b| keep(b)).count())
}

const fn mnemonic_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

/// A `%FACILITY[-SUB]-n-NAME:` message id from its percent sign, with an
/// optional space before the colon.
fn mnemonic(h: &[u8], at: usize) -> bool {
    let tail = |p: usize| {
        let name = run_of(h, p + 3, mnemonic_byte);
        let end = p + 3 + name;
        let end = end + usize::from(h.get(end) == Some(&b' '));
        shape(h, p, b"-d-") && name > 0 && h.get(end) == Some(&b':')
    };
    let fac_end = at + 1 + run_of(h, at + 1, mnemonic_byte);
    if fac_end == at + 1 {
        return false;
    }
    let sub = (h.get(fac_end) == Some(&b'-')).then(|| {
        fac_end
            + 1
            + run_of(h, fac_end + 1, |b| {
                b.is_ascii_uppercase() || b.is_ascii_digit()
            })
    });
    tail(fac_end) || sub.is_some_and(|end| end > fac_end + 1 && tail(end))
}

/// A year before the month, then a day and a time. `at` is the space before
/// the month.
fn year_first(h: &[u8], at: usize) -> bool {
    at.checked_sub(4)
        .and_then(|from| h.get(from..at))
        .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && h.get(at + 1).is_some_and(u8::is_ascii_uppercase)
        && h.get(at + 4) == Some(&b' ')
        && (shape(h, at + 5, b" d") || shape(h, at + 5, b"dd"))
        && shape(h, at + 7, b" dd:dd:dd")
}

/// A date three commas past the one `at` is on.
fn csv_date(h: &[u8], at: usize) -> bool {
    let mut comma = at;
    for _ in 0..3 {
        let Some(next) = h
            .get(comma + 1..)
            .and_then(|rest| memchr::memchr(b',', rest))
        else {
            return false;
        };
        comma += 1 + next;
    }
    shape(h, comma + 1, b"dddd/dd/dd") || shape(h, comma + 1, b"dddd-dd-dd")
}

/// A 10-digit epoch and a fraction after a `{"stamp":` opener.
fn epoch_fraction(h: &[u8], at: usize) -> bool {
    shape(h, at + br#"{"stamp":"#.len(), b"dddddddddd.")
}

/// Three numbers and a quoted message after ` ,`.
fn csv_ids(h: &[u8], at: usize) -> bool {
    let mut p = at + 2;
    for _ in 0..3 {
        let digits = run_of(h, p, |b| b.is_ascii_digit());
        if digits == 0 || h.get(p + digits) != Some(&b',') {
            return false;
        }
        p += digits + 1;
    }
    h.get(p) == Some(&b'"')
}

/// `ACTION/status `: `TCP_MISS/200 `.
fn action_status(h: &[u8], at: usize) -> bool {
    let name = if h.get(at..).is_some_and(|r| r.starts_with(b"NONE")) {
        4
    } else {
        3
    };
    let slash = at + name + run_of(h, at + name, |b| b.is_ascii_uppercase() || b == b'_');
    h.get(slash) == Some(&b'/') && shape(h, slash + 1, b"ddd ")
}

/// `YYYY:MM:DD-HH:MM:SS `.
fn colon_stamp(h: &[u8], at: usize) -> bool {
    shape(h, at, b"20dd:dd:dd-dd:dd:dd ")
}

/// A check at a literal hit gives the same verdict in a set's two-span call
/// as alone, in whichever span the line sits, and reports that span and hit.
#[test]
fn a_verify_reads_the_span_its_hit_is_in() {
    let rows: &[(&str, Verify, &str, &str, bool)] = &[
        (
            "epoch",
            epoch_fraction,
            r#"{"stamp":1402916387.529,"md5""#,
            r#"{"stamp":"#,
            true,
        ),
        (
            "millis",
            epoch_fraction,
            r#"{"stamp":1718052946003,"id""#,
            r#"{"stamp":"#,
            false,
        ),
        ("mnemonic", mnemonic, "x %SYS-5-CONFIG_I: y", "%", true),
        (
            "mnemonic sub",
            mnemonic,
            "x %ETHPORT-SPEED-5-X: y",
            "%",
            true,
        ),
        (
            "mnemonic space",
            mnemonic,
            "x %LINK-3-UPDOWN : y",
            "%",
            true,
        ),
        (
            "mnemonic no sev",
            mnemonic,
            "x %SYS-CONFIG_I: y",
            "%",
            false,
        ),
        ("mnemonic bare", mnemonic, "100% done", "%", false),
        (
            "year first",
            year_first,
            ": 2023 Aug  9 12:41:27 UTC:",
            " Aug",
            true,
        ),
        (
            "no year",
            year_first,
            "SGT: Jun  2 15:15:19 SGT",
            " Jun",
            false,
        ),
        ("no time", year_first, "in 2023 May the", " May", false),
        (
            "csv date",
            csv_date,
            "x,TRAFFIC,drop,2562,2024/12/02 18:26:37,y",
            ",TRAFFIC",
            true,
        ),
        (
            "csv dashes",
            csv_date,
            "x,SYSTEM,gen,1,2024-12-02 18:26:37",
            ",SYSTEM",
            true,
        ),
        ("csv no date", csv_date, "a,START,b,c,d", ",START", false),
        ("csv short", csv_date, "a,END,b", ",END", false),
        (
            "csv ids",
            csv_ids,
            r#"09/04 ,1,1000006,0,"TCP""#,
            " ,",
            true,
        ),
        ("csv text", csv_ids, "a ,b,c", " ,", false),
        ("action", action_status, "0 TCP_MISS/200 12", "TCP_", true),
        ("action none", action_status, "0 NONE/503 0", "NONE", true),
        (
            "action space",
            action_status,
            "200 TCP_NC_MISS GET",
            "TCP_",
            false,
        ),
        (
            "stamp",
            colon_stamp,
            "2023:04:28-00:00:04 host",
            "2023",
            true,
        ),
        (
            "stamp year only",
            colon_stamp,
            "2023:04 host",
            "2023",
            false,
        ),
    ];
    for &(name, verify, line, literal, want) in rows {
        let sig = Signature::builder()
            .any_of([literal])
            .verify(verify)
            .build()
            .unwrap();
        let set = SignatureSet::new([&sig]).unwrap();
        let at = line.find(literal).unwrap();
        let alone = set.best(line.as_bytes(), &mut set.scratch()).is_some();
        assert_eq!(alone, want, "{name} one span");
        let pad: &[u8] = b"pad";
        for (spans, s) in [([line.as_bytes(), pad], 0), ([pad, line.as_bytes()], 1)] {
            let got = set.best_spans(&spans, &mut set.scratch());
            assert_eq!(
                got.map(|m| (m.span, m.at)),
                want.then_some((s, at)),
                "{name} span {s}"
            );
        }
    }
}

/// A log-source table laid out as a detector that reads a message body and
/// its header fields lays one out: source, priority, markers, whether every
/// marker must appear, and a verify.
type Source = (
    &'static str,
    u8,
    &'static [&'static str],
    bool,
    Option<Verify>,
);

const SOURCES: [Source; 7] = [
    ("fw_a", 50, &["%VNDA-"], false, None),
    ("fw_b", 55, &["%VNDB-", "%VNDA-6-4300"], false, None),
    ("router", 10, &["%"], false, Some(mnemonic)),
    ("cef", 5, &["CEF:0|", "CEF:1|"], false, None),
    ("adc", 50, &["-PPE-"], false, None),
    ("netfilter", 50, &["IN=", " OUT=", " SRC="], true, None),
    ("vpn", 55, &["VpnTag:"], false, None),
];

/// Vendor and product pairs the caller reads after a `CEF:` or `LEEF:` opener.
const HEADERS: [(&str, u8, &str, &str); 3] = [
    ("dns", 60, "Acme", "Dns"),
    ("adc", 57, "Acme", "Adc"),
    ("waf", 56, "Acme", "Adc"),
];

/// A set over the kept sources, then one opener signature whose hit the
/// caller reads a header from.
struct Detector {
    set: SignatureSet,
    sources: Vec<(&'static str, u8)>,
    headers: Vec<(&'static str, u8, &'static str, &'static str)>,
}

impl Detector {
    fn new(candidates: &[&str]) -> Self {
        let keep = |s: &str| candidates.is_empty() || candidates.contains(&s);
        let mut sigs = Vec::new();
        let mut sources = Vec::new();
        for &(source, priority, markers, every, verify) in SOURCES.iter().filter(|s| keep(s.0)) {
            let b = Signature::builder().priority(priority);
            let b = if every {
                b.all_of(markers)
            } else {
                b.any_of(markers)
            };
            let b = match verify {
                Some(v) => b.verify(v),
                None => b,
            };
            // The detector asks at every hit, with no cap.
            sigs.push(b.verify_cap(None).build().unwrap());
            sources.push((source, priority));
        }
        let headers: Vec<_> = HEADERS.iter().copied().filter(|h| keep(h.0)).collect();
        if !headers.is_empty() {
            // The detector reads a header after every opener.
            sigs.push(
                Signature::builder()
                    .any_of(["CEF:", "LEEF:"])
                    .every_hit(true)
                    .build()
                    .unwrap(),
            );
        }
        Self {
            set: SignatureSet::new(&sigs).unwrap(),
            sources,
            headers,
        }
    }

    /// The pairs named by a `CEF:` or `LEEF:` header at the start of `hay`.
    fn header(&self, hay: &[u8], mut offer: impl FnMut(u8, usize)) {
        let open = if hay.starts_with(b"CEF:") { 4 } else { 5 };
        let mut fields = hay[open..].splitn(4, |&b| b == b'|');
        let (Some(version), Some(vendor), Some(product), Some(_)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return;
        };
        if version.is_empty() || !version.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
            return;
        }
        for (j, &(_, p, v, pr)) in self.headers.iter().enumerate() {
            if vendor.eq_ignore_ascii_case(v.as_bytes())
                && product.eq_ignore_ascii_case(pr.as_bytes())
            {
                offer(p, self.set.len() + j);
            }
        }
    }

    /// The highest priority wins, the earlier entry a tie, and a header pair
    /// ranks after every signature.
    fn detect(&self, body: &[u8], head: &[u8]) -> Option<&'static str> {
        let spans = [body, head];
        let mut best: Option<(u8, usize)> = None;
        let mut offer = |p: u8, i: usize| {
            if best.is_none_or(|(bp, bi)| p > bp || (p == bp && i < bi)) {
                best = Some((p, i));
            }
        };
        self.set
            .for_each_match_spans(&spans, &mut self.set.scratch(), |m| {
                match self.sources.get(m.index) {
                    Some(&(_, priority)) => offer(priority, m.index),
                    None => self.header(&spans[m.span][m.at..], &mut offer),
                }
            });
        best.map(|(_, i)| match self.sources.get(i) {
            Some(&(name, _)) => name,
            None => self.headers[i - self.set.len()].0,
        })
    }
}

/// Name, candidates, body, head, the source named, and whether a header
/// pair names it.
type Row<'a> = (
    &'a str,
    &'a [&'a str],
    String,
    &'a str,
    Option<&'a str>,
    bool,
);

/// A two-haystack detector's cases, with the answers the detector it is
/// modelled on gives.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 23 cases")]
fn a_detector_over_body_and_head_names_the_source() {
    let fw_a = "%VNDA-6-302013: Built inbound TCP connection 1 for outside:1.2.3.4/80";
    let cef = |vendor: &str, product: &str| format!("CEF:0|{vendor}|{product}|1.0|100|x|5|src=1");
    let rows: Vec<Row<'_>> = vec![
        ("fw_a", &[], fw_a.into(), "", Some("fw_a"), false),
        (
            "fw_a out, fw_b alone",
            &["fw_b"],
            fw_a.into(),
            "",
            None,
            false,
        ),
        (
            "fw_a out, router has it",
            &["fw_b", "router"],
            fw_a.into(),
            "",
            Some("router"),
            false,
        ),
        (
            "fw_b owns its marker",
            &[],
            "%VNDB-6-430003: x".into(),
            "",
            Some("fw_b"),
            false,
        ),
        (
            "fw_b wins a shared id",
            &[],
            "%VNDA-6-430003: x".into(),
            "",
            Some("fw_b"),
            false,
        ),
        (
            "router catch-all",
            &[],
            "Jan 1 r: %SYS-5-CONFIG_I: Configured".into(),
            "",
            Some("router"),
            false,
        ),
        (
            "router needs a severity",
            &[],
            "100% sure".into(),
            "",
            None,
            false,
        ),
        (
            "cef vendor and product",
            &[],
            cef("Acme", "Dns"),
            "",
            Some("dns"),
            true,
        ),
        ("cef case", &[], cef("ACME", "dns"), "", Some("dns"), true),
        (
            "cef unknown pair",
            &[],
            cef("Other", "Widget"),
            "",
            Some("cef"),
            false,
        ),
        (
            "cef pair goes to adc",
            &[],
            cef("Acme", "Adc"),
            "",
            Some("adc"),
            true,
        ),
        (
            "cef pair to waf without adc",
            &["waf"],
            cef("Acme", "Adc"),
            "",
            Some("waf"),
            true,
        ),
        (
            "a key set needs every key",
            &[],
            "IN=eth0 OUT= SRC=1.2.3.4".into(),
            "",
            Some("netfilter"),
            false,
        ),
        (
            "a key set missing one",
            &[],
            "IN=eth0 SRC=1.2.3.4".into(),
            "",
            None,
            false,
        ),
        ("empty", &[], String::new(), "", None, false),
        (
            "a marker in the head",
            &[],
            "x".into(),
            " web01 VpnTag: - ",
            Some("vpn"),
            false,
        ),
        (
            "a key set across both",
            &[],
            "IN=eth0 OUT=eth1".into(),
            " SRC=1.2.3.4",
            Some("netfilter"),
            false,
        ),
        (
            "a key short across both",
            &[],
            "IN=eth0".into(),
            " SRC=1",
            None,
            false,
        ),
        (
            "a key in both counts once",
            &[],
            "IN=a OUT=b".into(),
            "IN=c",
            None,
            false,
        ),
        (
            "a verify in the head",
            &[],
            "100%".into(),
            " %SYS-5-X: y",
            Some("router"),
            false,
        ),
        (
            "an id split between them",
            &[],
            "x %SYS-5".into(),
            "-X: y",
            None,
            false,
        ),
        (
            "a marker split between them",
            &[],
            "IN=a SRC=b O".into(),
            "UT=c",
            None,
            false,
        ),
        (
            "a cef header in the head",
            &[],
            "x".into(),
            " CEF:0|Acme|Dns|1|",
            Some("dns"),
            true,
        ),
        (
            "a later cef header names it",
            &[],
            format!("{} {}", cef("Other", "Widget"), cef("Acme", "Dns")),
            "",
            Some("dns"),
            true,
        ),
        (
            "a header in the head after one in the body",
            &[],
            cef("Other", "Widget"),
            " CEF:0|Acme|Dns|1|",
            Some("dns"),
            true,
        ),
        (
            "a verify past the default cap names nothing",
            &[],
            "%".repeat(20),
            "",
            None,
            false,
        ),
    ];
    for (name, candidates, body, head, want, by_header) in rows {
        let d = Detector::new(candidates);
        let (body, head) = (body.as_bytes(), head.as_bytes());
        assert_eq!(d.detect(body, head), want, "{name}");
        if !by_header {
            let best = d.set.best_spans(&[body, head], &mut d.set.scratch());
            let got = best.and_then(|m| d.sources.get(m.index)).map(|s| s.0);
            assert_eq!(got, want, "{name} best_spans");
        }
    }
}

/// The model the several-span call is held to: a signature reads the spans
/// it is anchored on, or all of them, fires when `may_match` without its
/// `all_of` literals holds on one of those, and finds each `all_of` literal
/// in one of them.
fn pooled(sig: &Signature, spans: &[&[u8]]) -> bool {
    let reads: Vec<&[u8]> = spans
        .iter()
        .copied()
        .filter(|s| {
            sig.anchored.is_empty() || sig.anchored.iter().any(|a| starts_with(s, a, sig.folded))
        })
        .collect();
    let mut rest = sig.clone();
    rest.all_of.clear();
    let head = |s: &[u8]| s.len().min(sig.within.unwrap_or(usize::MAX));
    !sig.is_literal_free()
        && reads.iter().any(|s| rest.may_match(s))
        && sig
            .all_of
            .iter()
            .all(|f| reads.iter().any(|s| f.find(&s[..head(s)]).is_some()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn one_span_is_the_one_span_call(
        specs in prop::collection::vec((spec_strategy(), any::<bool>()), 1..16),
        span in mixed_span(),
    ) {
        let sigs: Vec<Signature> = specs.iter().map(|(s, f)| build_spec(s, *f, false)).collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let mut scratch = set.scratch();
        let want = matches(&set, &span, &mut scratch);
        prop_assert_eq!(&matches_spans(&set, &[span.as_slice()], &mut scratch), &want);
        prop_assert_eq!(set.best_spans(&[span.as_slice()], &mut scratch), set.best(&span, &mut scratch));
        // No check here accepts position 0 of an empty span where it refuses
        // that of another, so an empty second span changes nothing that fires.
        let index = |ms: &[SignatureMatch]| ms.iter().map(|m| m.index).collect::<Vec<_>>();
        let padded = matches_spans(&set, &[span.as_slice(), &b""[..]], &mut scratch);
        prop_assert_eq!(index(&padded), index(&want));
    }

    #[test]
    fn several_spans_pool_all_of_and_verify_in_their_own_span(
        specs in prop::collection::vec((spec_strategy(), any::<bool>()), 1..16),
        spans in prop::collection::vec(mixed_span(), 2..4),
    ) {
        let sigs: Vec<Signature> = specs.iter().map(|(s, f)| build_spec(s, *f, false)).collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let spans: Vec<&[u8]> = spans.iter().map(Vec::as_slice).collect();
        // One scratch for both orders, as a caller reuses it.
        let mut scratch = set.scratch();
        for order in [spans.clone(), spans.iter().rev().copied().collect()] {
            let got = matches_spans(&set, &order, &mut scratch);
            let fired: Vec<usize> = got.iter().map(|m| m.index).collect();
            let want: Vec<usize> = (0..sigs.len()).filter(|&i| pooled(&sigs[i], &order)).collect();
            prop_assert_eq!(&fired, &want);
            for m in got {
                let sig = &sigs[m.index];
                let span = order[m.span];
                let reads = sig.anchored.is_empty()
                    || sig.anchored.iter().any(|a| starts_with(span, a, sig.folded));
                prop_assert!(reads, "signature {} fired from a span it doesn't read", m.index);
                if sig.any_of.is_empty() {
                    prop_assert_eq!(m.at, 0);
                } else {
                    let end = span.len().min(sig.within.unwrap_or(usize::MAX));
                    let hit = sig.any_of.iter().any(|f| {
                        span.get(m.at..end)
                            .is_some_and(|rest| starts_with(rest, f.bytes(), sig.folded))
                    });
                    prop_assert!(hit, "signature {} at {} is no any_of hit", m.index, m.at);
                }
            }
        }
    }
}

/// Every `(span, at)` an uncapped signature that reports every hit gives over
/// `spans`: each `any_of` hit in a span it reads, inside `within`, that
/// `verify` accepts, when it fires at all.
fn every_hit_model(sig: &Signature, spans: &[&[u8]]) -> Vec<(usize, usize)> {
    if !pooled(sig, spans) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (s, span) in spans.iter().enumerate() {
        if !(sig.anchored.is_empty()
            || sig
                .anchored
                .iter()
                .any(|a| starts_with(span, a, sig.folded)))
        {
            continue;
        }
        let end = span.len().min(sig.within.unwrap_or(usize::MAX));
        for at in 0..end {
            let hit = sig
                .any_of
                .iter()
                .any(|f| starts_with(&span[at..end], f.bytes(), sig.folded));
            if hit && sig.verify.is_none_or(|v| v(span, at)) {
                out.push((s, at));
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn every_hit_and_the_verify_cap_agree_with_the_model(
        specs in prop::collection::vec(
            (
                spec_strategy(),
                any::<bool>(),
                any::<bool>(),
                prop::sample::select(vec![None, Some(0), Some(1), Some(MAX_VERIFY)]),
            ),
            1..16,
        ),
        spans in prop::collection::vec(mixed_span(), 1..4),
    ) {
        let sigs: Vec<Signature> = specs
            .iter()
            .map(|(spec, folded, every, cap)| {
                let mut s = build_spec(spec, *folded, false);
                s.every_hit = *every;
                s.verify_cap = *cap;
                s
            })
            .collect();
        let set = SignatureSet::new(&sigs).unwrap();
        let spans: Vec<&[u8]> = spans.iter().map(Vec::as_slice).collect();
        let mut scratch = set.scratch();
        let got = matches_spans(&set, &spans, &mut scratch);
        let mut fired: Vec<usize> = got.iter().map(|m| m.index).collect();
        fired.dedup();
        let want: Vec<usize> = (0..sigs.len()).filter(|&i| pooled(&sigs[i], &spans)).collect();
        prop_assert_eq!(&fired, &want);
        for (i, sig) in sigs.iter().enumerate() {
            let hits: Vec<(usize, usize)> =
                got.iter().filter(|m| m.index == i).map(|m| (m.span, m.at)).collect();
            if !sig.every_hit || sig.any_of.is_empty() {
                prop_assert!(hits.len() <= 1, "signature {} reported {} hits", i, hits.len());
            } else if sig.verify_cap.is_none() {
                prop_assert_eq!(&hits, &every_hit_model(sig, &spans), "signature {}", i);
            }
        }
        // One span: the set fires what each signature alone says, and the
        // one-span call gives the same hits.
        let one = matches(&set, spans[0], &mut scratch);
        prop_assert_eq!(&one, &matches_spans(&set, &spans[..1], &mut scratch));
        let mut fired: Vec<usize> = one.iter().map(|m| m.index).collect();
        fired.dedup();
        let alone: Vec<usize> = (0..sigs.len())
            .filter(|&i| !sigs[i].is_literal_free() && sigs[i].may_match(spans[0]))
            .collect();
        prop_assert_eq!(fired, alone);
    }
}

fn keyed() -> Signature {
    Signature::builder()
        .anchored(["{"])
        .json_keys(["event", "host"])
        .build()
        .unwrap()
}

/// Enough unanchored literals that a set reads a span with its automaton.
fn pads() -> Vec<Signature> {
    (0..=DIRECT_LITERALS)
        .map(|i| {
            Signature::builder()
                .any_of([format!("pad{i}")])
                .build()
                .unwrap()
        })
        .collect()
}

/// A `\u00` escape of a character in a key matches a `json_keys` signature, and
/// no other backslash does.
#[test]
fn json_keys_match_an_escaped_key_character_and_no_other_escape() {
    let rows = [
        (r#"{"event":1,"host":2}"#, true),
        (r#"{"ev\u0065nt":1}"#, true),
        (r#"{"a":1,"h\u006Fst" : 2}"#, true),
        (r#"{"a":"\u0065"}"#, true),
        (r#"{"a":"x\ny","b\\":"\"z\""}"#, false),
        (r#"{"a":"\u0041\u003c\u00e9\u2603"}"#, false),
        (r#"{"a":"{\"event\":1}","b":2}"#, false),
        (r#"{"event":1,"ho\"#, false),
        (r#"x{"ev\u0065nt":1}"#, false),
        ("", false),
    ];
    let alone = keyed();
    let mut wide = vec![alone.clone()];
    wide.extend(pads());
    for (record, want) in rows {
        let span = record.as_bytes();
        assert_eq!(alone.may_match(span), want, "{record}");
        for set in [
            SignatureSet::new([&alone]).unwrap(),
            SignatureSet::new(&wide).unwrap(),
        ] {
            let got = matches(&set, span, &mut set.scratch());
            assert_eq!(got.iter().any(|m| m.index == 0), want, "{record}");
        }
    }
}

/// Any backslash matches a signature whose key an escape can spell without
/// `\u00`, and a folded signature reads either case of an escaped letter.
#[test]
fn json_keys_widen_for_a_key_with_a_slash_and_for_folded_letters() {
    let slash = Signature::builder()
        .anchored(["{"])
        .json_keys(["a/b"])
        .build()
        .unwrap();
    assert!(slash.may_match(br#"{"a\/b":1}"#));
    assert!(slash.may_match(br#"{"x":"\n"}"#));
    assert!(!slash.may_match(br#"{"x":1}"#));
    let folded = Signature::builder()
        .anchored(["{"])
        .json_keys(["event"])
        .ascii_case_insensitive(true)
        .build()
        .unwrap();
    let mut wide = vec![folded.clone()];
    wide.extend(pads());
    let sets = [vec![folded.clone()], wide].map(|sigs| SignatureSet::new(&sigs).unwrap());
    for (record, want) in [
        (r#"{"\u0045vent":1}"#, true),
        (r#"{"\u0065vent":1}"#, true),
        (r#"{"\u0031vent":1}"#, false),
        // JSON has no `\U`.
        (r#"{"\U0065vent":1}"#, false),
        (r#"{"\U0065vent":1,"\u0065vent":2}"#, true),
    ] {
        let span = record.as_bytes();
        assert_eq!(folded.may_match(span), want, "{record}");
        for set in &sets {
            let one = matches(set, span, &mut set.scratch());
            assert_eq!(one.iter().any(|m| m.index == 0), want, "{record}");
            let two = matches_spans(set, &[span, b""], &mut set.scratch());
            assert_eq!(two.iter().any(|m| m.index == 0), want, "{record}");
        }
    }
}

/// Over several spans a `json_keys` signature fires on an escaped key in a
/// span it reads, and in one it doesn't, it doesn't.
#[test]
fn json_keys_read_the_escaped_key_of_any_span_the_signature_reads() {
    let set = SignatureSet::new([&keyed()]).unwrap();
    let rows: [(&[&[u8]], bool); 4] = [
        (&[br#"{"a":1}"#, br#"{"ho\u0073t":2}"#], true),
        (&[br#"{"event":1}"#, br#"{"ho\u0073t":2}"#], true),
        (&[br#"{"ho\u0073t":2}"#, b"[1]"], true),
        (&[br#"{"a":1}"#, br#"["ho\u0073t":2]"#], false),
    ];
    for (spans, want) in rows {
        let got = matches_spans(&set, spans, &mut set.scratch());
        assert_eq!(!got.is_empty(), want, "{spans:?}");
    }
}

proptest! {
    #[test]
    fn a_json_keys_signature_agrees_alone_and_in_a_set(
        pieces in prop::collection::vec(
            prop::sample::select(vec![
                "{", "\"event\"", "\"host\"", "\"ev\\u0065nt\"", "\\", "\\\"", "\"", ":", " ",
                "x", ",",
            ]),
            0..24,
        ),
    ) {
        let span = pieces.concat().into_bytes();
        let alone = keyed();
        let want = alone.may_match(&span);
        let mut wide = vec![alone.clone()];
        wide.extend(pads());
        for set in [SignatureSet::new([&alone]).unwrap(), SignatureSet::new(&wide).unwrap()] {
            let one = matches(&set, &span, &mut set.scratch());
            prop_assert_eq!(one.iter().any(|m| m.index == 0), want);
            let two = matches_spans(&set, &[span.as_slice(), b""], &mut set.scratch());
            prop_assert_eq!(two.iter().any(|m| m.index == 0), want);
        }
    }
}

/// A `json_keys` escape fires wherever it lies, `within` or not, alone, in a
/// set of few literals, in a set read by its automaton and over several spans,
/// while a literal key past `within` doesn't.
#[test]
fn json_keys_escapes_ignore_within_and_literal_keys_do_not() {
    let bounded = Signature::builder()
        .anchored(["{"])
        .json_keys(["event"])
        .within(1)
        .build()
        .unwrap();
    let mut wide = vec![bounded.clone()];
    wide.extend(pads());
    let rows = [
        (r#"{"a":1,"ev\u0065nt":2}"#, true),
        (r#"{"a":1,"event":2}"#, false),
    ];
    for (record, want) in rows {
        let span = record.as_bytes();
        assert_eq!(bounded.may_match(span), want, "{record}");
        for set in [
            SignatureSet::new([&bounded]).unwrap(),
            SignatureSet::new(&wide).unwrap(),
        ] {
            let one = matches(&set, span, &mut set.scratch());
            assert_eq!(one.iter().any(|m| m.index == 0), want, "{record}");
            let two = matches_spans(&set, &[span, b"{}"], &mut set.scratch());
            assert_eq!(two.iter().any(|m| m.index == 0), want, "{record}");
        }
    }
}

/// A span an escape fires on is one `could_fire` lets through, for a
/// signature with no anchor whose escape is shorter than its keys.
#[test]
fn could_fire_lets_through_a_span_an_escape_fires_on() {
    let unanchored = Signature::builder().json_keys(["event"]).build().unwrap();
    let slashed = Signature::builder().json_keys(["a/b"]).build().unwrap();
    for (sig, span) in [(&unanchored, r"\u006"), (&slashed, r"\")] {
        let set = SignatureSet::new([sig]).unwrap();
        assert!(sig.may_match(span.as_bytes()), "{span}");
        assert_eq!(matches(&set, span.as_bytes(), &mut set.scratch()).len(), 1);
        assert!(set.could_fire(span.as_bytes()), "{span}");
    }
}

proptest! {
    #[test]
    fn no_literal_starts_before_the_place_first_literal_gives(
        exact in prop::collection::vec("[abc]{1,5}", 1..12),
        folded in prop::collection::vec("[abc]{1,5}", 0..12),
        span in "[abcABC.]{0,24}",
    ) {
        let sig = |words: &[String], fold| {
            let builder = Signature::builder().ascii_case_insensitive(fold);
            builder.any_of(words).build().unwrap()
        };
        let set = SignatureSet::new(&[sig(&exact, false), sig(&folded, true)]).unwrap();
        let low = span.to_ascii_lowercase();
        let starts = exact.iter().filter_map(|w| span.find(w.as_str()));
        let least = starts.chain(folded.iter().filter_map(|w| low.find(w.as_str()))).min();
        let given = set.first_literal(span.as_bytes());
        prop_assert_eq!(given.is_some(), least.is_some());
        prop_assert!(given <= least, "{:?} past {:?}", given, least);
    }

    #[test]
    fn a_span_a_set_fires_on_passes_could_fire(
        pieces in prop::collection::vec(
            prop::sample::select(vec![
                "{", "\"event\"", "\"a/b\"", "\\u006", "\\u0065", "\\", "\"", ":", "x", ",",
            ]),
            0..12,
        ),
    ) {
        let sigs = [
            keyed(),
            Signature::builder().json_keys(["event"]).build().unwrap(),
            Signature::builder().json_keys(["a/b"]).build().unwrap(),
        ];
        let mut wide = sigs.to_vec();
        wide.extend(pads());
        let span = pieces.concat().into_bytes();
        for set in [SignatureSet::new(&sigs).unwrap(), SignatureSet::new(&wide).unwrap()] {
            for cut in 0..=span.len() {
                let head = &span[..cut];
                let fired = matches(&set, head, &mut set.scratch());
                prop_assert!(fired.is_empty() || set.could_fire(head), "{:?}", head);
            }
        }
    }
}
