// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/pii_tests.rs
// Purpose:   The PII validators against the recorded output for the shared fixture
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use serde_json::Value;

use super::super::field::CredentialMatcher;
use super::super::redact::Redactor;
use super::super::report::{FindKind, Layer, RuleMeta};
use super::super::{AllowlistConfig, Layers, ScrubRules, Scrubber};
use super::*;

/// The validators of our rows with `regions` on.
fn in_regions(regions: &[&str]) -> Result<Vec<Pii>, Box<BuildError>> {
    validators(ROWS.clone(), regions)
}

/// Every row's validator, the `au` region's included.
fn defaults() -> Result<Vec<Pii>, Box<BuildError>> {
    in_regions(&["au"])
}

/// The validator `id` names.
fn row(id: &str) -> Pii {
    let mut all = defaults().unwrap().into_iter();
    all.find(|v| v.id() == id).unwrap()
}

/// A field whose key anchors every check.
const KEYED: Context<'static> = Context {
    keyed: true,
    counted: false,
    tokens: Tokens { spans: &[] },
};

/// Whether `text` is, end to end, a number check `id` takes.
fn is(id: &str, text: &str) -> bool {
    row(id)
        .confirmed_each(text, KEYED)
        .contains(&(0..text.len()))
}

/// Whether `n`, ASCII digits, passes Luhn.
fn luhn(n: &str) -> bool {
    digits::luhn(&n.bytes().map(|b| b - b'0').collect::<Vec<_>>())
}

/// `text` with every candidate `v` confirms replaced by its mask token.
fn scrub_one(v: &Pii, text: &str) -> String {
    let token = RuleMeta::new(v.id(), Layer::Pii).token;
    let mut out = String::new();
    let mut copied = 0;
    v.confirmed(text, Context::default(), |m| {
        out.push_str(&text[copied..m.start]);
        Redactor::Mask.write_str(&mut out, &token, b"");
        copied = m.end;
    });
    out.push_str(&text[copied..]);
    out
}

/// `len` hex digits from `seed`, built at run time so no key-like literal sits
/// in source.
fn hex(seed: u64, len: usize) -> String {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            char::from_digit(u32::try_from(x >> 60).unwrap(), 16).unwrap()
        })
        .collect()
}

fn narrowing() -> toml::Table {
    include_str!("../../../../../../tests/fixtures/scrub/narrowing_fixtures.toml")
        .parse()
        .unwrap()
}

fn strings<'a>(table: &'a toml::Value, key: &str) -> Vec<&'a str> {
    table[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

#[test]
fn a_card_needs_its_grouping_or_a_card_word() {
    let narrowing = narrowing();
    let cards = &narrowing["credit_card"];
    let v = defaults().unwrap();
    let card = v.iter().find(|v| v.id() == "credit-card").unwrap();
    for text in strings(cards, "redact") {
        let out = scrub_one(card, text);
        assert!(
            out != text && out.contains("[CREDIT_CARD_REDACTED]"),
            "{text}"
        );
    }
    for text in strings(cards, "unchanged") {
        assert_eq!(scrub_one(card, text), text);
    }
    let start = cards["epoch_ms_start"].as_integer().unwrap();
    let count = cards["epoch_ms_count"].as_integer().unwrap();
    let luhn_valid = (start..start + count)
        .map(|ms| ms.to_string())
        .filter(|ms| {
            assert_eq!(scrub_one(card, ms), *ms);
            luhn(ms)
        })
        .count();
    assert!(
        luhn_valid > 50,
        "the run must hold Luhn-valid values to prove anything"
    );
}

#[test]
fn every_fixture_sample_matches_the_recorded_output() {
    let expected: Value = serde_json::from_str(include_str!(
        "../../../../../../tests/fixtures/scrub/pii_expected.json"
    ))
    .unwrap();
    let mut wrong = Vec::new();
    let mut checked = 0;
    // With no region on, an AU sample comes out unchanged, as beta recorded it.
    for regions in [&[][..], &["au"]] {
        let validators = in_regions(regions).unwrap();
        for (section, kinds) in expected.as_object().unwrap() {
            if section.starts_with('_') {
                continue;
            }
            let id = section.replace('_', "-");
            if section == "phone" && cfg!(not(feature = "scrub-phone")) {
                continue;
            }
            let v = validators.iter().find(|v| v.id() == id);
            let region_off = regions.is_empty() && section.starts_with("au_");
            for (kind, pairs) in kinds.as_object().unwrap() {
                for pair in pairs.as_array().unwrap() {
                    let input = pair[0].as_str().unwrap();
                    let want = if region_off {
                        input
                    } else {
                        pair[1].as_str().unwrap()
                    };
                    // A section no validator owns is recorded unmasked, and
                    // every validator reads it.
                    let got = v.map_or_else(
                        || {
                            assert_eq!(input, want, "no validator for {section}");
                            validators
                                .iter()
                                .fold(input.to_owned(), |text, v| scrub_one(v, &text))
                        },
                        |v| scrub_one(v, input),
                    );
                    checked += 1;
                    if got != want {
                        wrong.push(format!(
                            "{regions:?} {section}.{kind}: {input:?} -> {got:?}, want {want:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        checked,
        if cfg!(feature = "scrub-phone") {
            2 * 69
        } else {
            2 * 60
        }
    );
}

/// An id a word or number runs on after is found at its own end, and an
/// IBAN in lower case or grouped by dashes is one. A rejected read never
/// hides a valid id that starts inside it.
#[test]
fn an_id_followed_by_more_is_found_at_its_own_end() {
    let v = defaults().unwrap();
    let iban = v.iter().find(|v| v.id() == "iban").unwrap();
    for (text, want) in [
        (
            "IBAN GB82WEST12345698765432 100 EUR",
            "IBAN [IBAN_REDACTED] 100 EUR",
        ),
        (
            "DE89370400440532013000 BIC COBADEFFXXX",
            "[IBAN_REDACTED] BIC COBADEFFXXX",
        ),
        ("GB82 WEST 1234 5698 7654 32 OK", "[IBAN_REDACTED] OK"),
        ("GB82 WEST 1234 5698 7654 32 0000", "[IBAN_REDACTED] 0000"),
        ("GB82WEST12345698765432X", "[IBAN_REDACTED]X"),
        ("gb82west12345698765432", "[IBAN_REDACTED]"),
        ("GB82-WEST-1234-5698-7654-32", "[IBAN_REDACTED]"),
        (
            "ref XX12 GB82 WEST 1234 5698 7654 32",
            "ref XX12 [IBAN_REDACTED]",
        ),
        ("GB82WEST123456987654321", "GB82WEST123456987654321"),
    ] {
        assert_eq!(scrub_one(iban, text), want, "{text}");
    }
    #[cfg(feature = "scrub-phone")]
    {
        let phone = v.iter().find(|v| v.id() == "phone").unwrap();
        for (text, want) in [
            (
                "+14155552671 2024-01-01T10:00",
                "[PHONE_REDACTED] 2024-01-01T10:00",
            ),
            ("call +61 412 345 678 at 10", "call [PHONE_REDACTED] at 10"),
            (
                "call \u{ff0b}61 412 345 678 at 10",
                "call [PHONE_REDACTED] at 10",
            ),
            ("call 61 412 345 678 at 10", "call 61 412 345 678 at 10"),
        ] {
            assert_eq!(scrub_one(phone, text), want, "{text}");
        }
    }
}

/// With no default region the phone parser refuses every number without a
/// plus, so the check skipping those before the parser changes no answer.
#[cfg(feature = "scrub-phone")]
#[test]
fn a_number_without_a_plus_never_parses_with_no_region() {
    use rlibphonenumber::PHONE_NUMBER_UTIL;
    for text in [
        "0412 345 678",
        "(415) 555-2671",
        "020 7946 0958",
        "00 44 20 7946 0958",
        "011 44 20 7946 0958",
        "14155552671",
        "61412345678",
        "tel:0412345678",
    ] {
        assert!(PHONE_NUMBER_UTIL.parse(text, None).is_err(), "{text}");
    }
}

/// An AU keyword anchors its number as a whole word or its plural in the 30
/// characters before it, as `TFNs`, `TFNo` and `ABNs` do, and never inside a
/// longer word, as in `abnormally`, `outfname` or a name holding `acn`. A
/// number with a valid check digit and no keyword is left.
#[test]
fn an_au_keyword_anchors_as_a_whole_word() {
    let v = defaults().unwrap();
    let check = |id: &str| v.iter().find(|v| v.id() == id).unwrap();
    // The 8-digit check takes this date, so only a keyword tells them apart.
    assert!(is("au-tfn", "20240113"));
    for (id, text, masked) in [
        ("au-abn", "ABN: 53 004 085 616", true),
        ("au-abn", "abn_no 53004085616", true),
        ("au-abn", "ABNs 53 004 085 616", true),
        ("au-abn", "Australian Business Number: 53004085616", true),
        ("au-abn", "exited abnormally 53 004 085 616", false),
        ("au-acn", "acn 004 085 616", true),
        (
            "au-acn",
            "IMMacNotificationCenterManager 004 085 616",
            false,
        ),
        ("au-tfn", "TFNs 123 456 782", true),
        ("au-tfn", "TFNo: 123 456 782", true),
        ("au-tfn", "Tax File No: 123 456 782", true),
        ("au-tfn", "taxfile no 123456782", true),
        ("au-tfn", "tax file no123456782", false),
        ("au-tfn", "tax file no\u{ff11}23456782", true),
        ("au-tfn", "tfn lodged 20240113", true),
        ("au-tfn", "on 20240113 at 10", false),
        ("au-tfn", "outfname=report-20240113.csv", false),
        ("au-tfn", "Tax file: 123 456 782", false),
        ("au-tfn", "no keyword 123 456 782", false),
        ("au-medicare", "Medicare card 2428 77813 2", true),
    ] {
        assert_eq!(
            scrub_one(check(id), text).contains("_REDACTED]"),
            masked,
            "{id}: {text}"
        );
    }
}

/// A region's rows build only once named, the default ones are `PII_RULES` in
/// order, and the regions the rows name are `PII_REGIONS`.
#[test]
fn a_region_builds_only_once_named() {
    let ids = |regions: &[&str]| -> Vec<String> {
        let checks = in_regions(regions).unwrap();
        checks.iter().map(|v| v.id().to_owned()).collect()
    };
    assert_eq!(ids(&[]), crate::sub::scrub::scrub::PII_RULES);
    assert_eq!(ids(&["xx"]), crate::sub::scrub::scrub::PII_RULES);
    let all: Vec<&str> = ROWS.iter().map(|row| &*row.id).collect();
    assert_eq!(ids(&["au"]), all);
    let mut regions: Vec<&str> = ROWS.iter().filter_map(|row| row.region).collect();
    regions.dedup();
    assert_eq!(regions, crate::sub::scrub::scrub::PII_REGIONS);
}

/// The caller's check whose keys an inline TOML table holds.
fn own(keys: &str) -> NumberCheck {
    let config = RuleConfig::from_toml(&format!("[pii]\nadd = [{{ {keys} }}]"));
    config.unwrap().pii.add.remove(0)
}

/// A build runs 32 checks, the last as any other, and fails past that rather
/// than give two one bit. A log's unit has 63 bits for them.
#[test]
fn a_build_runs_32_checks() {
    use super::super::logfp::{Unit, UnitOf};
    for checks in [31, 32, 33] {
        let mut config = RuleConfig::default();
        for i in super::super::PII_RULES.len()..checks {
            let word = if i + 1 == checks { "last" } else { "w" };
            let keys = format!("id = \"own-{i}\", digits = [4], words = [\"{word}\"]");
            config.add_check(own(&keys)).unwrap();
        }
        match Scrubber::new(&config).map(|s| s.scrub_text(b"last 1234").unwrap()) {
            Ok(out) if checks < 33 => {
                let want = format!("last [OWN_{}_REDACTED]", checks - 1);
                assert_eq!(out, want.as_bytes());
            }
            got => assert!(matches!(
                got,
                Err(ScrubError::TooManyPiiChecks {
                    checks: 33,
                    most: 32
                })
            )),
        }
    }
    let mut unit = Unit::new(UnitOf::Text, b"card");
    assert!(unit.anchors(62, &row("credit-card")));
    assert!(!unit.names_credential(CredentialMatcher::default_terms()));
}

/// Each named check digit takes a published number and leaves one digit off,
/// in text, under a key and beside a kind. A second scrub changes
/// nothing, and a token's word reaches the number after it.
#[cfg(feature = "scrub-json")]
#[test]
fn a_check_of_your_own_masks_its_numbers() {
    let mut config = RuleConfig::default();
    for keys in [
        r#"id = "nl-bsn", digits = [9], gaps = [4, 6], separators = " .", words = ["bsn", "burger service nummer"], check = { weighted = { weights = [9, 8, 7, 6, 5, 4, 3, 2, 10], modulus = 11 } }"#,
        r#"id = "ca-sin", digits = [9], gaps = [3, 6], separators = "- ", words = ["sin"], check = "luhn""#,
        r#"id = "rs-account", digits = [18], check = "mod97""#,
        r#"id = "us-ssn", digits = [9], gaps = [3, 5], separators = "-", words = ["social security"]"#,
        r#"id = "badge", digits = [4], gaps = [2], words = ["badge"]"#,
        // As long as a word may be.
        r#"id = "longest", digits = [5], words = ["abcdefghijklmnopqrstuvwxyz"]"#,
    ] {
        config.add_check(own(keys)).unwrap();
    }
    let s = Scrubber::new(&config).unwrap();
    // `~` is a non-breaking hyphen.
    for line in r#"BSN 111222333 -> BSN <NL_BSN>
bsn=1112.22.333 -> bsn=<NL_BSN>
Burgerservicenummers: 1112 22 333 -> Burgerservicenummers: <NL_BSN>
BSN 111222333 then some other words 111222333 -> BSN <NL_BSN> then some other words <NL_BSN>
order 111222333, BSN 111222334, BSN 1112-22-333, BSN 11122 2333 -> =
SIN 046~454~286, 046 454 287 -> SIN <CA_SIN>, 046 454 287
to 260005601001611379, 260005601001611378 -> to <RS_ACCOUNT>, 260005601001611378
social security 078-05-1120, 078 05 1120 -> social security <US_SSN>, 078 05 1120
badge 12 34 56 -> badge <BADGE>
Abcdefghijklmnopqrstuvwxyz: 12345 -> Abcdefghijklmnopqrstuvwxyz: <LONGEST>
abcdefghijklmnopqrstuvwxyzes: 12345 -> abcdefghijklmnopqrstuvwxyzes: <LONGEST>
{"bsn":111222333,"n":111222333} -> {"bsn":"<NL_BSN>","n":111222333}
{"type":"BSN","number":"111222333"} -> {"type":"BSN","number":"<NL_BSN>"}"#
        .lines()
    {
        let (text, want) = line.split_once(" -> ").unwrap();
        let text = text.replace('~', "\u{2011}");
        let want = want.replace('<', "[").replace('>', "_REDACTED]");
        let scrub = |text: &[u8]| match text {
            [b'{', ..] => s.scrub_json(text),
            _ => s.scrub_text(text),
        };
        let out = scrub(text.as_bytes()).unwrap_or_else(|| b"=".to_vec());
        assert_eq!(String::from_utf8_lossy(&out), want, "{text}");
        assert_eq!(scrub(&out), None, "{text}");
    }
}

/// `add` fails on a taken id and `replace` on a missing one, for a rule and a
/// check alike, and a refused call changes nothing. A replaced check keeps
/// its place and runs with its region off. An added one runs last, so where
/// two overlap ours wins.
#[test]
fn a_check_or_rule_joins_by_its_id() {
    let named = |id: &str| {
        own(&format!(
            "id = \"{id}\", digits = [9, 16], words = [\"card\"]"
        ))
    };
    let rule = |id: &str, start: &str| {
        let toml = format!("[[rules]]\nid = \"{id}\"\nregex = \"{start}_[a-z]{{8}}\"");
        RuleConfig::from_toml(&toml).unwrap().rules.remove(0)
    };
    let mut config = RuleConfig::bundled().unwrap();
    let before = config.clone();
    for id in ["credit-card", "au-tfn", "github-pat", "credential-field"] {
        let taken = |r| matches!(r, Err(ScrubError::Taken(taken)) if taken == id);
        assert!(taken(config.add_check(named(id))), "{id}");
        assert!(taken(config.add_rule(rule(id, "own"))), "{id}");
    }
    let missing = |r| matches!(r, Err(ScrubError::Missing(_)));
    assert!(missing(config.replace_check(named("github-pat"))));
    assert!(missing(config.replace_rule(rule("credit-card", "own"))));
    for bad in r#"digits = [8], words = ["w"]
id = "a b", digits = [8], words = ["w"]
id = "x", digits = [0, 8], words = ["w"]
id = "x", digits = [20], words = ["w"]
id = "x", digits = [8]
id = "x", digits = [8], words = ["w  w"]
id = "x", digits = [8], words = ["abcdefghijklmnopqrstuvwxyza"]
id = "x", digits = [8], gaps = [8], check = "luhn"
id = "x", digits = [8], separators = "/", check = "luhn"
id = "x", digits = [2], check = { weighted = { weights = [1], modulus = 11 } }
id = "x", digits = [1], check = { weighted = { weights = [1], modulus = 9, remainder = 9 } }"#
        .lines()
    {
        let refused = config.add_check(own(bad));
        assert!(matches!(refused, Err(ScrubError::Check(..))), "{bad}");
    }
    assert_eq!(config, before);

    config.add_check(named("member-card")).unwrap();
    config.replace_check(named("au-tfn")).unwrap();
    config.add_rule(rule("own-key", "own")).unwrap();
    config.replace_rule(rule("own-key", "OWN")).unwrap();
    let rules = super::super::ScrubRules::new(&config).unwrap();
    let ids: Vec<&str> = rules.0.pii.iter().map(Pii::id).collect();
    let ours = super::super::PII_RULES;
    assert_eq!(ids, [ours, &["au-tfn", "member-card"]].concat());
    let out = Scrubber::new(&config).unwrap();
    let out = out.scrub_text(b"card 4111111111111111, 123456789, OWN_abcdefgh own_abcdefgh");
    assert_eq!(
        String::from_utf8(out.unwrap()).unwrap(),
        "card [CREDIT_CARD_REDACTED], [AU_TFN_REDACTED], [OWN_KEY_REDACTED] own_abcdefgh"
    );
    // An AU number's name is no credential's.
    let is_term = |name: &&str| CredentialMatcher::default_terms().matches(name, "");
    assert!(!["tfn", "medicare"].iter().any(is_term));
}

/// A check that can't run fails the build whichever layers it has, as one with them all does.
#[test]
fn a_bad_check_fails_a_build_with_its_layer_off() {
    type Want = fn(&ScrubError) -> bool;
    let rows: [(bool, &str, &str, Want); 3] = [
        (true, "[0]", "x", |e| matches!(e, ScrubError::Check(..))),
        (true, "[8]", "email", |e| matches!(e, ScrubError::Taken(_))),
        (false, "[8]", "x", |e| matches!(e, ScrubError::Missing(_))),
    ];
    for (add, digits, id, want) in rows {
        let check = own(&format!(
            "id = \"{id}\", digits = {digits}, words = [\"w\"]"
        ));
        let mut config = RuleConfig::default();
        if add {
            config.pii.add.push(check);
        } else {
            config.pii.replace.push(check);
        }
        for layers in [Layers::ALL, Layers::ALL.without(Layers::PII)] {
            let built = ScrubRules::builder().layers(layers).build(&config);
            assert!(
                built.as_ref().is_err_and(want),
                "{digits} {id} {layers:?}: {built:?}"
            );
        }
    }
}

/// A length listed twice reads each number once.
#[test]
fn a_length_listed_twice_counts_once() {
    let mut config = RuleConfig::default();
    config
        .add_check(own(
            "id = \"badge\", digits = [4, 6, 4], words = [\"badge\"]",
        ))
        .unwrap();
    let kept = AllowlistConfig {
        regexes: vec!["1234$".to_owned()],
        ..AllowlistConfig::default()
    };
    let s = ScrubRules::builder()
        .build(&config)
        .and_then(|rules| rules.policy().allow_rules(["badge"], kept).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let out = s
        .scrub_text_with(b"badge 1234, 123456", &mut scratch, &mut report)
        .unwrap();
    assert_eq!(out, b"badge 1234, [BADGE_REDACTED]");
    assert_eq!(report.count("badge", FindKind::Redacted), 1);
    assert_eq!(report.count("badge", FindKind::AllowlistedValue), 1);
}

/// A kind member that is a card word anchors the card check, and one holding
/// an AU number's words anchors its check only with `au` on.
#[test]
fn a_kind_anchors_the_checks_its_words_key() {
    let anchored = |regions: &[&str], value: &str| -> Vec<String> {
        let checks = in_regions(regions).unwrap();
        let gate = Gate::new(&checks).unwrap();
        let bits = gate.kind_anchors(value);
        checks
            .iter()
            .zip(0..)
            .filter(|&(_, k)| bits >> k & 1 == 1)
            .map(|(c, _)| c.id().to_owned())
            .collect()
    };
    let none: &[&str] = &[];
    for (value, without, with) in [
        ("card", &["credit-card"][..], &["credit-card"][..]),
        ("Debit Card", &["credit-card"], &["credit-card"]),
        (
            "\u{4fe1}\u{7528}\u{5361}",
            &["credit-card"],
            &["credit-card"],
        ),
        ("visa", &["credit-card"], &["credit-card"]),
        ("tfn", none, &["au-tfn"]),
        ("Tax File Number", none, &["au-tfn"]),
        ("Medicare Card", none, &["au-medicare"]),
        ("card number", none, none),
        ("Australian Business Number", none, &["au-abn"]),
        ("ACNs", none, &["au-acn"]),
        ("email", none, none),
        ("account", none, none),
        ("discard", none, none),
    ] {
        assert_eq!(anchored(&[], value), without, "{value}");
        let mut with = with.to_vec();
        with.sort_by_key(|id| ROWS.iter().position(|row| row.id == *id));
        assert_eq!(anchored(&["au"], value), with, "{value} with au");
    }
}

#[test]
fn checksums_reject_one_digit_off() {
    for (id, takes, leaves) in [
        (
            "credit-card",
            // Digits of other scripts are digits.
            &["4111 1111 1111 1111", "\u{664}111111111111111"][..],
            &["4111 1111 1111 1112", "4111", "\u{664}111111111111112"][..],
        ),
        ("au-abn", &["53 004 085 616"], &["53 004 085 617"]),
        ("au-acn", &["004 085 616"], &["004 085 617"]),
        // An 8-digit TFN passes by the first eight weights, the last eight, or 10,7,8,4,6,3,5,1.
        (
            "au-tfn",
            &["123 456 782", "87654321", "10000004", "10000001"],
            &["123 456 783", "12345678", "10000002", "1234567"],
        ),
        // A leading 1 isn't a card type, and issue or person 0 isn't one.
        (
            "au-medicare",
            &["2428 77813 2", "24287781321"],
            &["2428 77814 2", "1428778132", "2428778130", "24287781320"],
        ),
        (
            "iban",
            &["GB82 WEST 1234 5698 7654 32"],
            &["GB82 WEST 1234 5698 7654 33"],
        ),
    ] {
        for text in takes {
            assert!(is(id, text), "{id} {text}");
        }
        for text in leaves {
            assert!(!is(id, text), "{id} {text}");
        }
    }
}

/// The decimal digits of every script are runs of ten from a zero, which is
/// how a digit's value is read from its place.
#[test]
fn decimal_digits_read_by_their_place_in_a_run_of_ten() {
    assert!(!DECIMALS.is_empty());
    for &(lo, hi) in DECIMALS.iter() {
        assert_eq!((hi - lo + 1) % 10, 0, "{lo:x}..{hi:x}");
    }
    for (c, d) in [
        ('0', 0),
        ('9', 9),
        ('\u{660}', 0),
        ('\u{663}', 3),
        ('\u{ff19}', 9),
        ('\u{966}', 0),
        ('\u{1d7ce}', 0),
        ('\u{1d7d9}', 1),
        ('\u{1d7ff}', 9),
    ] {
        assert_eq!(decimal(c), Some(d), "{c:?}");
    }
    for c in [
        'a', ' ', '\u{bd}', '\u{b9}', '\u{2080}', '\u{2167}', '\u{4e00}', '\u{e9}',
    ] {
        assert_eq!(decimal(c), None, "{c:?}");
    }
}

/// A card, grouped or behind a card word, reads the same in the digits and
/// spaces of other scripts as in ASCII ones, in the pattern and in the check.
#[test]
fn digits_and_spaces_of_other_scripts_are_confirmed_as_ascii_ones_are() {
    let v = defaults().unwrap();
    let find = |id: &str| v.iter().find(|v| v.id() == id).unwrap();
    for zero in ['0', '\u{660}', '\u{ff10}', '\u{966}', '\u{1d7ce}'] {
        for space in [' ', '\u{a0}', '\u{202f}', '\u{3000}', '\u{2009}'] {
            let script = |text: &str| -> String {
                text.chars()
                    .map(|c| match c.to_digit(10) {
                        Some(d) => char::from_u32(u32::from(zero) + d).unwrap(),
                        None if c == ' ' => space,
                        None => c,
                    })
                    .collect()
            };
            for (id, text) in [
                ("credit-card", "card 4111 1111 1111 1111"),
                ("credit-card", "4111 1111 1111 1111"),
                ("credit-card", "5500 000000 00004"),
                ("credit-card", "pan 4111111111111111"),
                ("au-tfn", "tfn 123 456 782"),
                ("au-abn", "abn 53 004 085 616"),
                ("au-acn", "acn 004 085 616"),
                ("au-medicare", "medicare 2428 77813 2"),
            ] {
                let out = scrub_one(find(id), &script(text));
                assert!(out.contains("_REDACTED]"), "{id}: {out:?}");
            }
            let off = script("card 4111 1111 1111 1112");
            assert_eq!(scrub_one(find("credit-card"), &off), off);
        }
    }
    // A group of mixed scripts is a number all the same, a dash groups too,
    // and letters in a group are not digits.
    for space in [' ', '\u{a0}', '\u{202f}', '\u{2009}'] {
        let text = format!("GB82{space}WEST{space}1234{space}5698{space}7654{space}32");
        assert!(
            scrub_one(find("iban"), &text).contains("REDACTED"),
            "{space:?}"
        );
    }
    let card = find("credit-card");
    assert!(scrub_one(card, "card \u{ff14}111-1111-1111-1111").contains("REDACTED"));
    for dash in ['-', '\u{2010}', '\u{2011}', '\u{2013}', '\u{ff0d}'] {
        let text = format!("4111{dash}1111{dash}1111{dash}1111");
        assert!(scrub_one(card, &text).contains("REDACTED"), "{dash:?}");
    }
    let letters = "card 4111 1111 11a1 1111";
    assert_eq!(scrub_one(card, letters), letters);
}

#[test]
fn a_keyword_counts_only_within_30_characters() {
    const CARD: &str = "4111111111111111";
    let near = format!("pan {}{CARD}", " ".repeat(25));
    let far = format!("pan {}{CARD}", " ".repeat(27));
    let v = defaults().unwrap();
    let card = v.iter().find(|v| v.id() == "credit-card").unwrap();
    assert!(scrub_one(card, &near).contains("[CREDIT_CARD_REDACTED]"));
    assert_eq!(scrub_one(card, &far), far);
    let near = format!("pan {}{CARD}", "\u{e9}".repeat(25));
    assert!(scrub_one(card, &near).contains("[CREDIT_CARD_REDACTED]"));
    // A written token counts as one, and unwritten text as spelt.
    let found = |text: &str, tokens: Tokens<'_>| {
        let cx = Context {
            tokens,
            ..Context::default()
        };
        !card.confirmed_each(text, cx).is_empty()
    };
    for (token, blanks, near) in [
        ("[CREDENTIAL_FIELD_REDACTED]", 24, true),
        ("[x.y/\u{43a}_REDACTED]", 24, true),
        ("[CREDENTIAL_FIELD_REDACTED]", 26, false),
    ] {
        let text = format!("pan {token}{}{CARD}", " ".repeat(blanks));
        let span = 4..4 + token.len();
        let spans = std::slice::from_ref(&span);
        assert_eq!(found(&text, Tokens::written(spans)), near, "{text:?}");
        assert!(!found(&text, Tokens::default()), "{text:?}");
    }
    let s =
        crate::sub::scrub::scrub::Scrubber::new(&crate::sub::scrub::scrub::RuleConfig::default())
            .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Text that isn't UTF-8 reads whole, so a keyword before an invalid
    // sequence, or on the line before, still counts.
    let rows: [(&[u8], &[u8]); 4] = [
        (
            b"creditcard: seen x-4111111111111111 at",
            b"creditcard: [CREDENTIAL_FIELD_REDACTED] x-[CREDIT_CARD_REDACTED] at",
        ),
        (
            b"creditcard: seen, 4111111111111111",
            b"creditcard: [CREDENTIAL_FIELD_REDACTED], [CREDIT_CARD_REDACTED]",
        ),
        (
            b"pan \xff 4111111111111111",
            b"pan \xff [CREDIT_CARD_REDACTED]",
        ),
        (
            b"pan\npassword: x \xff 4111111111111111",
            b"pan\npassword: [CREDENTIAL_FIELD_REDACTED] \xff [CREDIT_CARD_REDACTED]",
        ),
    ];
    for (text, want) in rows {
        let out = s.scrub_text_with(text, &mut scratch, &mut report);
        assert_eq!(out.as_deref(), Some(want), "{}", text.escape_ascii());
    }
}

/// A secret's token counts as one character of a keyword's window whatever
/// its rule id spells, punctuation, a hyphen or a letter outside ASCII, in
/// mask and hash form.
#[test]
fn a_token_counts_as_one_character_for_a_custom_rule_id() {
    use crate::sub::scrub::scrub::{HashKey, Redaction, RuleConfig, ScrubRules};
    for id in [
        "acme.key/v2",
        "acme-key",
        "\u{43a}\u{43b}\u{44e}\u{447}-api",
        "a+b~c",
    ] {
        let toml = format!(
            "[[rules]]\nid = \"{id}\"\nregex = '''acme_[a-z0-9]{{8}}'''\nkeywords = [\"acme_\"]\n"
        );
        let rules = ScrubRules::builder()
            .build(&RuleConfig::from_toml(&toml).unwrap())
            .unwrap();
        let key = HashKey::new(*b"token-window-key-16").unwrap();
        for redaction in [Redaction::Mask, Redaction::Hash(key)] {
            let s = rules.policy().redaction(redaction).build().unwrap();
            let (mut scratch, mut report) = (s.scratch(), s.report());
            // 20 blanks leave `pan` 26 characters back with the token as one.
            let text = format!("pan acme_q1w2e3r4{} 4111111111111111", " ".repeat(20));
            let out = s
                .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                .map(|o| String::from_utf8(o).unwrap())
                .unwrap();
            assert!(!out.contains("4111111111111111"), "{id}: {out}");
        }
    }
}

/// A card or an IBAN set straight after or before a word of a script
/// written without spaces is found, and an ASCII letter beside one still
/// keeps it out.
#[test]
fn an_id_beside_a_word_of_a_script_without_spaces_is_found() {
    let v = defaults().unwrap();
    let find = |id: &str| v.iter().find(|v| v.id() == id).unwrap();
    for (id, text) in [
        ("credit-card", "card\u{53f7}\u{7801}4111111111111111"),
        ("credit-card", "card 4111111111111111\u{53f7}"),
        ("au-abn", "ABN\u{53f7}\u{7801}53004085616"),
        ("au-abn", "abn 53 004 085 616\u{53f7}"),
        ("au-acn", "ACN\u{756a}\u{53f7}004085616"),
        ("au-tfn", "TFN\u{756a}\u{53f7}123456782"),
        ("au-medicare", "medicare\u{756a}\u{53f7}2428778132"),
        ("iban", "\u{8d26}\u{6237}GB82WEST12345698765432"),
        ("iban", "GB82WEST12345698765432\u{53f7}"),
    ] {
        assert!(
            scrub_one(find(id), text).contains("_REDACTED]"),
            "{id}: {text}"
        );
    }
    for (id, text) in [
        ("credit-card", "card x4111111111111111"),
        ("credit-card", "card 4111111111111111x"),
        ("au-abn", "abn x53004085616"),
        ("au-tfn", "tfn 123456782x"),
        ("iban", "xGB82WEST12345698765432"),
    ] {
        assert_eq!(scrub_one(find(id), text), text, "{id}");
    }
}

/// An address whose domain is parted by a dot IDNA reads as one, an
/// ideographic or full-width full stop, is masked. A last label with no
/// letter in it, combining marks alone, isn't a domain.
#[test]
fn an_address_with_any_idna_dot_is_masked() {
    let v = defaults().unwrap();
    let email = v.iter().find(|v| v.id() == "email").unwrap();
    for dot in ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'] {
        let text = format!("mail alice@mail{dot}example{dot}com today");
        assert_eq!(
            scrub_one(email, &text),
            "mail [EMAIL_REDACTED] today",
            "{dot:?}"
        );
    }
    let japanese = "mail user@\u{4f8b}\u{3048}.\u{30c6}\u{30b9}\u{30c8} today";
    assert_eq!(scrub_one(email, japanese), "mail [EMAIL_REDACTED] today");
    for text in ["x@y.\u{301}", "x@y.\u{301}\u{302}", "x@y.1\u{301}"] {
        assert_eq!(scrub_one(email, text), text, "{text:?}");
    }
}

/// A card word joined to a letter with case, accented or not, is part of a
/// longer word. One beside a letter of a script with no case still counts, and
/// so does one that starts at a capital.
#[test]
fn a_card_word_inside_an_accented_word_does_not_count() {
    let v = defaults().unwrap();
    let card = v.iter().find(|v| v.id() == "credit-card").unwrap();
    for (text, masked) in [
        ("pan\u{e9} 4111111111111111", false),
        ("\u{e9}card 4111111111111111", false),
        ("panel 4111111111111111", false),
        ("pan 4111111111111111", true),
        ("cc_number 4111111111111111", true),
        ("visa\u{5361}4111111111111111", true),
        ("myCCs 4111111111111111", true),
        ("card1 4111111111111111", true),
        ("pan2 4111111111111111", true),
        ("\u{652f}\u{4ed8}card 4111111111111111", true),
    ] {
        let out = scrub_one(card, text);
        assert_eq!(
            out.contains("[CREDIT_CARD_REDACTED]"),
            masked,
            "{text:?}: {out}"
        );
    }
}

#[test]
fn email_masks_addresses_and_leaves_lookalikes() {
    let v = defaults().unwrap();
    let email = v.iter().find(|v| v.id() == "email").unwrap();
    for (input, want) in [
        ("q=alice%40example.com&x=1", "q=[EMAIL_REDACTED]&x=1"),
        ("cc o'brien@example.ie", "cc [EMAIL_REDACTED]"),
        ("email='user@example.com'", "email='[EMAIL_REDACTED]'"),
        ("'o'brien@example.ie'", "'[EMAIL_REDACTED]'"),
        ("d'arcy-o'neil@example.com", "[EMAIL_REDACTED]"),
        ("to=%22bob%2540example.com%22", "to=%22[EMAIL_REDACTED]%22"),
        ("q=%253Dalice%2540example.com", "q=%253D[EMAIL_REDACTED]"),
        (
            "q=%2522alice%2540example.com%2522",
            "q=%2522[EMAIL_REDACTED]%2522",
        ),
        ("q=%253Falice@example.com", "q=%253F[EMAIL_REDACTED]"),
        ("q=%253dalice%40example.com", "q=%253d[EMAIL_REDACTED]"),
        ("pkg@1.2.3 and user@10.0.0.1", "pkg@1.2.3 and user@10.0.0.1"),
        (
            "_SYSTEMD_UNIT=user@1000.service",
            "_SYSTEMD_UNIT=user@1000.service",
        ),
        (
            "/user-1001.slice/user@1001.service/app.slice",
            "/user-1001.slice/user@1001.service/app.slice",
        ),
        ("getty@tty1.service", "getty@tty1.service"),
        // `.target` is a delegated top-level domain as well as a unit type.
        ("ops@corp.target", "[EMAIL_REDACTED]"),
        ("ops@host.service.example.com", "[EMAIL_REDACTED]"),
        ("ops@corp.internal", "[EMAIL_REDACTED]"),
    ] {
        assert_eq!(scrub_one(email, input), want, "{input}");
    }
}

/// Every string anywhere in `value`.
fn all_strings(value: &toml::Value, out: &mut Vec<String>) {
    match value {
        toml::Value::String(s) => out.push(s.clone()),
        toml::Value::Array(items) => items.iter().for_each(|v| all_strings(v, out)),
        toml::Value::Table(table) => table.values().for_each(|v| all_strings(v, out)),
        _ => {}
    }
}

/// The gate names a validator exactly where its check passes, its words
/// unread, so skipping one changes no result.
#[test]
fn the_gate_names_a_validator_wherever_its_check_passes() {
    let validators = defaults().unwrap();
    let gate = Gate::new(&validators).unwrap();
    let mut texts: Vec<String> = [
        "",
        "2026-11-28T11:00:00.123Z INFO web01 request served path=/v1/items/7 status=200 bytes=259",
        "card 4111 1111 1111 1111 on file",
        "IBAN GB82 WEST 1234 5698 7654 32",
        "ABN 51 824 753 556",
        "ACN 004 085 616",
        "medicare 2123 45670 1",
        "TFN 123 456 782",
        "call +61 2 9374 4000 today",
        "mail bob@example.com",
        "epoch 1764288000123 and id 12345678",
        "caf\u{e9} 51 824 753 556 na\u{ef}ve 4111-1111-1111-1111",
    ]
    .map(str::to_owned)
    .to_vec();
    all_strings(&toml::Value::Table(narrowing()), &mut texts);

    texts.extend(
        [
            "12",
            "AB12",
            "GB82WEST12345698765432",
            "\u{663}\u{664} \u{665}",
            "a@b",
            "%40",
        ]
        .map(str::to_owned),
    );
    let mut fired = vec![0_usize; validators.len()];
    for text in &texts {
        let candidates = gate.candidates(text);
        for (k, v) in validators.iter().enumerate() {
            let own = !v.confirmed_each(text, KEYED).is_empty();
            assert!(
                gate.may_find(text.as_bytes()) || !own,
                "{} on {text:?}",
                v.id()
            );
            let named = candidates >> k & 1 == 1;
            // An address or a phone number is read only once its check runs.
            let unread = v.email.is_some() || (named && v.id() == "phone");
            assert_eq!(named, own || unread, "{} on {text:?}", v.id());
            fired[k] += usize::from(own);
        }
    }
    for (v, n) in validators.iter().zip(fired) {
        assert!(n > 0 && n < texts.len(), "{}: {n}", v.id());
    }
}

/// A plain `email_candidates`: the body tried from every permitted start.
fn email_candidates_by_regex(body: &Regex, text: &str, on: &mut impl FnMut(Range<usize>)) {
    let mut at = 0;
    while let Some((i, c)) = text[at..].char_indices().next() {
        let start = at + i;
        if is_local(c) && email_may_start(text, start) {
            let input = Input::new(text.as_bytes())
                .range(start..)
                .anchored(Anchored::Yes);
            if let Some(m) = body.find(input) {
                on(whole_code(text, start)..m.end());
                at = m.end();
                continue;
            }
            at = local_part_end(text, start);
            continue;
        }
        at = start + c.len_utf8();
    }
}

const EMAIL_ALPHABET: &[&str] = &[
    "a",
    "bob",
    "x1",
    "_",
    "-",
    ".",
    "+",
    "@",
    "%40",
    "%2540",
    "%2B",
    "%252b",
    "%",
    "25",
    "40",
    "example",
    ".com",
    " ",
    "\"",
    ":",
    "é",
    "\n",
    "/",
    "2B",
    "7",
    "@timestamp",
    r"\u003c",
    r"\u00e9",
    r"\u002B",
    r"\",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20_000))]

    /// A word with no at sign after it is skipped, and the addresses found
    /// are the ones the body finds from every start.
    #[test]
    fn email_candidates_are_the_bodys_matches(
        parts in proptest::collection::vec(proptest::sample::select(EMAIL_ALPHABET.to_vec()), 0..30)
    ) {
        static EMAIL: std::sync::LazyLock<Regex> =
            std::sync::LazyLock::new(|| row("email").email.unwrap());
        let text = parts.concat();
        let (mut found, mut by_regex) = (Vec::new(), Vec::new());
        email_candidates(&EMAIL, &text, &mut |m| found.push(m));
        email_candidates_by_regex(&EMAIL, &text, &mut |m| by_regex.push(m));
        proptest::prop_assert_eq!(found, by_regex, "{:?}", text);
    }
}

/// What may sit between a card's or an IBAN's characters.
const GAP: &str = r"[\p{Zs}\p{Pd}\t._]{0,3}";

/// The regex of what each row reads, the longest match from a start first.
/// An ASCII digit at a number's ends has a word boundary beside it.
fn pattern(id: &str) -> String {
    let run =
        |body: &str| format!(r"(?:(?-u:\b)[0-9]|[\d--[0-9]]){body}(?:[0-9](?-u:\b)|[\d--[0-9]])");
    match id {
        "credit-card" => run(&format!(r"(?:{GAP}\d){{11,17}}{GAP}")),
        "iban" => format!(r"(?-u:\b)[A-Za-z]{{2}}\d{{2}}(?:{GAP}[A-Za-z0-9]){{11,30}}"),
        "phone" => r"[+\x{ff0b}]\d[\d \-.()]{6,20}\d".to_owned(),
        "au-abn" => run(r"\d\p{Zs}?\d{3}\p{Zs}?\d{3}\p{Zs}?\d{2}"),
        "au-acn" => run(r"\d{2}\p{Zs}?\d{3}\p{Zs}?\d{2}"),
        "au-medicare" => run(r"\d{3}\p{Zs}?\d{5}\p{Zs}?(?:\d\p{Zs}?)?"),
        "au-tfn" => run(r"\d{2}\p{Zs}?\d{3}\p{Zs}?\d{1,2}"),
        other => panic!("no pattern for {other}"),
    }
}

/// Whether `candidate`, a whole match, passes check `v`.
fn passes(v: &Pii, candidate: &str) -> bool {
    match &v.row.find {
        Find::Number(n) => {
            let d: Vec<u8> = candidate.chars().filter_map(decimal).collect();
            n.digits.contains(&d.len()) && n.check.passes(&d)
        }
        #[cfg(feature = "scrub-phone")]
        Find::Phone => rlibphonenumber::PHONE_NUMBER_UTIL
            .parse(candidate, None)
            .is_ok_and(|n| rlibphonenumber::PHONE_NUMBER_UTIL.is_valid_number(&n)),
        _ => {
            let id: String = candidate
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            candidate
                .chars()
                .all(|c| c.is_ascii() || !c.is_alphanumeric())
                && id.to_uppercase().parse::<iban::Iban>().is_ok()
        }
    }
}

/// The numbers `regex` and check `v` find in `text`. A match is cut back to
/// each shorter end that splits no run of digits. A number is tried at every
/// end, and an IBAN or a phone number at the longest that passes, the search
/// going on after it.
fn by_pattern(regex: &Regex, v: &Pii, text: &str) -> Vec<Range<usize>> {
    let is_digit = |c: char| decimal(c).is_some();
    let card = v.id() == "credit-card";
    let nests = matches!(v.row.find, Find::Number(_));
    let (mut found, mut at) = (Vec::new(), 0);
    while let Some(m) = regex.find(Input::new(text).range(at..)) {
        let (start, longest) = (m.start(), m.end());
        at = start + text[start..].chars().next().unwrap().len_utf8();
        let before = text[..start].chars().next_back();
        if before.is_some_and(|c| is_digit(c) || (!card && matches!(c, '+' | '\u{ff0b}'))) {
            continue;
        }
        for (i, c) in text[start..longest].char_indices().rev() {
            let end = start + i + c.len_utf8();
            let next = text[end..].chars().next();
            let joins = next.is_some_and(|n| n.is_ascii_alphanumeric() || n == '_');
            if !c.is_alphanumeric()
                || (is_digit(c) && next.is_some_and(is_digit))
                || (nests && end < longest && c.is_ascii() && joins)
                || !passes(v, &text[start..end])
            {
                continue;
            }
            found.push(start..end);
            if !nests {
                at = end;
                break;
            }
        }
    }
    found
}

/// Whether `candidate` is grouped 4-4-4-4, 4-6-5 or 4-6-4 with one gap.
fn grouped(candidate: &str) -> bool {
    let is_digit = |c: char| decimal(c).is_some();
    let split = |by: &dyn Fn(char) -> bool| -> Vec<String> {
        let parts = candidate.split(by).filter(|p| !p.is_empty());
        parts.map(str::to_owned).collect()
    };
    let gaps = split(&is_digit);
    let lens: Vec<usize> = split(&|c| !is_digit(c))
        .iter()
        .map(|g| g.chars().count())
        .collect();
    matches!(lens[..], [4, 4, 4, 4] | [4, 6, 4 | 5])
        && gaps
            .iter()
            .all(|g| *g == gaps[0] && !g.contains(['.', '_']))
}

/// Every numeric row finds what its pattern and check do, on corpus lines and
/// on generated text of gaps, neighbours and digits of three scripts. With no
/// word in the text, the cards kept are the grouped ones.
#[test]
fn each_number_is_the_one_its_pattern_finds() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    use proptest::prelude::*;
    let rows: Vec<(Regex, Pii)> = defaults()
        .unwrap()
        .into_iter()
        .filter(|v| v.email.is_none())
        .map(|v| (Regex::new(&pattern(v.id())).unwrap(), v))
        .collect();
    let holds = |text: &str| {
        let mut found = 0;
        for (regex, v) in &rows {
            let want = by_pattern(regex, v, text);
            assert_eq!(
                v.confirmed_each(text, KEYED),
                want,
                "{} on {text:?}",
                v.id()
            );
            if v.id() == "credit-card" && !text.contains(char::is_alphabetic) {
                let kept: Vec<_> = want
                    .iter()
                    .filter(|m| grouped(&text[(*m).clone()]))
                    .collect();
                let got = v.confirmed_each(text, Context::default());
                assert_eq!(got.iter().collect::<Vec<_>>(), kept, "{text:?}");
            }
            found += want.len();
        }
        found
    };
    let tags = [
        "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json", "ndjson",
        "naughty", "xml", "http",
    ];
    let mut found = 0;
    for_each_record_of(&tags, |r| found += holds(&String::from_utf8_lossy(r.bytes)));
    assert!(found > 100, "{found} numbers in the corpus");
    let pieces = [
        "4111",
        "1111",
        "5500",
        "0004",
        "1",
        "12",
        "3",
        "7",
        "0",
        "123",
        "456",
        "00",
        "4111 1111 1111 1111",
        "5500 0000 0000 0004",
        "3782 822463 10005",
        "4111\u{2013}1111",
        "GB82 WEST 1234 5698 7654 32",
        "GB82WEST12345698765432",
        "no9386011117947",
        "DE89",
        "51 824 753 556",
        "004 085 616",
        "2428 77813 2",
        "123 456 782",
        "87654321",
        "10000001",
        "+61 2 9374 4000",
        "+14155552671",
        "+",
        "\u{ff0b}",
        "(",
        " ",
        " ",
        " ",
        "\u{a0}",
        "-",
        ".",
        "_",
        "\t",
        "\u{2013}",
        "\u{3000}",
        "\u{200b}",
        "\u{ad}",
        "\u{5361}",
        "\u{e9}",
        "x",
        "\u{663}\u{664}",
        "\u{ff11}",
        "\u{ff14}\u{ff11}\u{ff11}\u{ff11}",
        "\u{85}",
        "\n",
        ",",
    ];
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(40_000));
    runner
        .run(
            &proptest::collection::vec(proptest::sample::select(pieces.to_vec()), 0..16),
            |parts| {
                holds(&parts.concat());
                Ok(())
            },
        )
        .unwrap();
}

/// What `card` masks in `text`, in order.
fn masked_spans(card: &Pii, text: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    card.confirmed(text, Context::default(), |m| spans.push(m));
    spans
}

/// A card read whole beats a shorter one it overlaps: the digits past the shorter
/// card's end are masked with it, not left in the clear.
#[test]
fn a_card_that_overlaps_a_shorter_card_is_masked_whole() {
    let card = row("credit-card");
    for text in [
        "card 4111 1111 1111 1111 3",
        "card 5500 0000 0000 0004-6",
        "card 4111 1111 1111 1111\u{a0}3",
    ] {
        let spans = masked_spans(&card, text);
        assert_eq!(spans.len(), 1, "{text:?}");
        assert_eq!((spans[0].start, spans[0].end), (5, text.len()), "{text:?}");
    }
}

/// A card whose wider candidate ends inside a run of digits is still found in its prefix.
#[test]
fn a_wide_candidate_that_ends_inside_a_digit_run_leaves_its_prefix_card_found() {
    let card = row("credit-card");
    for text in [
        "\u{5361}\u{53f7}4111 1111 1111 1111 123456789",
        "\u{5361}\u{53f7}4111 1111 1111 1111 \u{663}\u{664}\u{665}\u{666}\u{667}\u{668}",
        "\u{e9}4111 1111 1111 1111-1234567890123",
        "card 4111 1111 1111 1111 1234567890123",
    ] {
        let own = "4111 1111 1111 1111";
        let at = text.find(own).unwrap();
        let spans = masked_spans(&card, text);
        let whole = |m: &Range<usize>| m.start <= at && at + own.len() <= m.end;
        assert!(spans.iter().any(whole), "{text:?}: {spans:?}");
    }
}

/// A scrubber over the default rules with `allow` as the credit card's
/// allowlist, checking every [`LogFp`] member as any other value.
fn scrubber_allowing(stopwords: &[&str]) -> crate::sub::scrub::scrub::Scrubber {
    use crate::sub::scrub::scrub::AllowlistConfig;
    crate::sub::scrub::scrub::ScrubRules::new(&crate::sub::scrub::scrub::RuleConfig::default())
        .unwrap()
        .policy()
        .log_fp(LogFp::ALL)
        .allow_rules(
            ["credit-card"],
            AllowlistConfig {
                stopwords: stopwords.iter().map(|w| (*w).to_owned()).collect(),
                ..AllowlistConfig::default()
            },
        )
        .build()
        .unwrap()
}

/// Whether a regex finds a card word set apart from other letters and digits in the
/// [`PROXIMITY`] characters before `at`, or a Chinese one anywhere in them.
fn after_a_card_word(text: &str, at: usize) -> bool {
    static WORD: LazyLock<Regex> = LazyLock::new(|| {
        let words = CARD_WORDS.join("|");
        Regex::new(&format!(r"(?i)\b(?:{words})s?\b|\x{{5361}}\x{{53f7}}")).unwrap()
    });
    let window = text[..at].char_indices().rev().take(PROXIMITY).last();
    let from = window.map_or(at, |(i, _)| i);
    WORD.find_iter(&text[..at]).any(|m| m.start() >= from)
}

/// The production scrubber masks every card the pattern can read, grouped or after a
/// card word, that no allowlist exempts on its own, whatever it overlaps: `stopwords`
/// exempt the cards holding one.
fn production_masks_every_card(
    s: &crate::sub::scrub::scrub::Scrubber,
    stopwords: &[&str],
    text: &str,
) {
    static CARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(&pattern("credit-card")).unwrap());
    let k = s
        .compiled()
        .pii
        .iter()
        .position(|v| v.id() == "credit-card")
        .unwrap();
    let card = &s.compiled().pii[k];
    let mut unit = logfp::Unit::new(logfp::UnitOf::Text, text.as_bytes());
    let (masked, _, _) = s.pii_spans(k, text, Context::default(), &mut unit);
    let mut wanted = by_pattern(&CARD, card, text);
    wanted.retain(|m| grouped(&text[m.clone()]) || after_a_card_word(text, m.start));
    for want in wanted {
        let lower = text[want.clone()].to_lowercase();
        if stopwords.iter().any(|w| lower.contains(w)) {
            continue;
        }
        assert!(
            masked
                .iter()
                .any(|m| m.start <= want.start && want.end <= m.end),
            "{text:?} allowing {stopwords:?}: {want:?} is a card no allowlist exempts and is not inside {masked:?}"
        );
    }
}

/// Every card the pattern can read is masked through the production scrubber, with and
/// without an allowlist that exempts the cards holding one of a few groups.
#[test]
fn the_production_scrubber_masks_every_card_no_allowlist_exempts() {
    use proptest::prelude::*;
    let allows: [&[&str]; 5] = [&[], &["4111"], &["5500"], &["0004"], &["3340", "9800"]];
    let scrubbers: Vec<_> = allows.iter().map(|a| scrubber_allowing(a)).collect();
    let pieces = [
        "4111",
        "1111",
        "5500",
        "0004",
        "3340",
        "9124",
        "0063",
        "4548",
        "9800",
        "1",
        "12",
        "3",
        "4111 1111 1111 1111",
        "5500 0000 0000 0004",
        "3340 9124 0063 4548 9800",
        " ",
        "\u{a0}",
        "-",
        "\u{200b}",
        "\u{ad}",
        "\u{202e}",
        "\u{2066}",
        "\u{200f}",
        "\u{5361}",
        "\u{5361}\u{53f7}",
        "\u{e9}",
        "x",
        "card ",
        "\u{663}\u{664}",
        "\u{ff11}\u{ff12}",
        "\u{3000}",
    ];
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(20_000));
    runner
        .run(
            &(
                proptest::collection::vec(proptest::sample::select(pieces.to_vec()), 0..16),
                0..allows.len(),
            ),
            |(parts, which)| {
                production_masks_every_card(&scrubbers[which], allows[which], &parts.concat());
                Ok(())
            },
        )
        .unwrap();
}

/// The same over every corpus line and naughty string, with no allowlist.
#[test]
fn the_production_scrubber_masks_every_card_on_corpus_lines() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    let s = scrubber_allowing(&[]);
    let tags = [
        "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json", "ndjson",
        "naughty", "xml", "http",
    ];
    let n = for_each_record_of(&tags, |r| {
        production_masks_every_card(&s, &[], &String::from_utf8_lossy(r.bytes));
    });
    assert!(n > 100, "{n}");
}

/// Cards inside a longer card each reach the caller: the longest, and the shorter
/// ones that end a run of digits, the one the older reading couldn't see included.
#[test]
fn every_card_nested_inside_a_longer_one_is_confirmed() {
    let card = row("credit-card");
    let text = "\u{5361}\u{53f7}4111 1111 1111 1111 3";
    let start = "\u{5361}\u{53f7}".len();
    let outer = start..text.len();
    let inner = start..start + "4111 1111 1111 1111".len();
    assert_eq!(
        card.confirmed_each(text, Context::default()),
        [outer.clone(), inner]
    );
    // Merged for a caller that exempts none, they are the outer span alone.
    assert_eq!(masked_spans(&card, text), [outer]);
    // The same card ends a run of digits in the older reading too.
    let plain = "card 4111 1111 1111 1111 3";
    assert_eq!(
        card.confirmed_each(plain, Context::default()),
        [5..plain.len(), 5..24]
    );
}

/// `prefix` with the one digit after it that makes it pass Luhn.
fn luhn_completed(prefix: &str) -> String {
    (0..10)
        .map(|d| format!("{prefix}{d}"))
        .find(|n| luhn(n))
        .unwrap()
}

/// A candidate is a [`LogFp`] member only on the member's own evidence, and
/// sensitive context beats every member: a card word or an anchoring key
/// before a value makes it no member. A long integer needs `blk_` or a
/// counting name, because no context is no evidence.
#[test]
fn a_log_fp_member_needs_its_own_evidence_and_no_sensitive_context() {
    let v = defaults().unwrap();
    let card = v.iter().find(|v| v.id() == "credit-card").unwrap();
    let ms: &str = &luhn_completed("174850354301");
    let us: &str = &luhn_completed("176411655312345");
    let ns: &str = &luhn_completed("176411655312345678");
    let int: &str = &luhn_completed("411111111111111111");
    let untold = Context::default();
    let counted = Context {
        counted: true,
        ..Context::default()
    };
    let keyed = Context {
        keyed: true,
        ..Context::default()
    };
    let rows = [
        (card, "ts=", ms, "", untold, Some(LogFp::EpochMs)),
        (card, "ts=", us, "", untold, Some(LogFp::EpochUs)),
        (card, "ts=", ns, "", untold, Some(LogFp::EpochNs)),
        (card, "blk_-", int, "", untold, Some(LogFp::Int64)),
        (card, "bytes=", int, "", untold, Some(LogFp::Int64)),
        (card, "caf\u{e9}_id=", int, "", untold, Some(LogFp::Int64)),
        (card, "", int, "", counted, Some(LogFp::Int64)),
        (card, "", int, "", untold, None),
        (card, "card=", ms, "", untold, None),
        (card, "", ms, "", keyed, None),
        (card, "card ", int, "", counted, None),
        (
            card,
            "{a1b2c3d4-e5f6-a7b8-",
            "4111-111111111111",
            "}",
            untold,
            Some(LogFp::UuidTail),
        ),
        (
            card,
            "S-1-5-21-",
            "4111111111-111111",
            "-1001",
            untold,
            Some(LogFp::WinSid),
        ),
        (
            card,
            "S-1-0x000000000005-21-",
            "4111111111-111111",
            "-1001",
            untold,
            None,
        ),
        // Only a token that parses whole as a SID is one.
        (
            card,
            "S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-",
            "4111111111-111111",
            "-1001",
            untold,
            None,
        ),
        (
            card,
            "S-1-5-21-",
            "4111111111-111111",
            "-4294967296",
            untold,
            None,
        ),
        (
            card,
            "S-1-5-21-",
            "4111111111-111111",
            "-1001x",
            untold,
            None,
        ),
        (
            card,
            "S-1-0x5-21-",
            "4111111111-111111",
            "-1001",
            untold,
            None,
        ),
        (
            card,
            "X-1-5-21-",
            "4111111111-111111",
            "-1001",
            untold,
            None,
        ),
    ];
    for (v, before, part, after, cx, want) in rows {
        let text = format!("{before}{part}{after}");
        let m = before.len()..before.len() + part.len();
        let mut rows = logfp::Rows::default();
        assert_eq!(v.log_fp(&text, &m, cx, &mut rows), want, "{text}");
    }
}

/// A member is read whole: a token joined to more text by a dash, a dot, a
/// slash or a letter, or one that parses only in part, is no member, so the
/// card or address in it is checked.
#[test]
fn a_log_fp_member_is_its_whole_token() {
    let v = defaults().unwrap();
    let check = |id: &str| v.iter().find(|v| v.id() == id).unwrap();
    let (card, email) = (check("credit-card"), check("email"));
    let ms: &str = &luhn_completed("174850354301");
    let us: &str = &luhn_completed("176411655312345");
    let ns: &str = &luhn_completed("176411655312345678");
    let int: &str = &luhn_completed("411111111111111111");
    let (sid, guid) = ("4111111111-111111", "4111-111111111111");
    let (fan, spaced, dashed) = (
        "Fan speeds ( 3000 ",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
    );
    let algo = "chacha20-poly1305@openssh.com";
    let big: &str = &luhn_completed("999999999999999999");
    let below_min: &str = &luhn_completed("930000000000000000");
    let kex_list = format!(
        "debug2: KEX algorithms: {}",
        "curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
    );
    let rows = [
        (card, "ts=", ms, "", Some(LogFp::EpochMs)),
        (card, "ts=", ms, ".5", None),
        (card, "4-", us, "", None),
        (card, "id/", ns, "", None),
        (card, "bytes=", int, "-1", None),
        (card, "xblk_-", int, "", None),
        (card, "", ms, "-01", None),
        (card, "1.", ms, "", None),
        (
            card,
            "{a1b2c3d4-e5f6-a7b8-",
            guid,
            "}",
            Some(LogFp::UuidTail),
        ),
        (card, "{a1b2-3d4-e5f6-a7b8-", guid, "}", None),
        (card, "{xa1b2c3d4-e5f6-a7b8-", guid, "}", None),
        (card, "S-1-5-21-", sid, "-1001", Some(LogFp::WinSid)),
        (card, "S-1-4294967296-21-", sid, "-1001", None),
        (card, "S-1-281474976710656-21-", sid, "-1001", None),
        (card, "S-1-05-21-", sid, "-1001", None),
        (card, "S-1-5-21-", sid, "-01001", None),
        (card, "_S-1-5-21-", sid, "-1001", None),
        (card, "S-1-5-21-", sid, "-1001.5", None),
        (card, fan, spaced, " 3000 )", Some(LogFp::DigitColumns)),
        (card, fan, dashed, " 3000 3000 )", None),
        (card, fan, spaced, " 3000rpm )", None),
        (email, "kex: ", algo, "", Some(LogFp::SshAlgo)),
        (email, "kex: ", algo, ".4111111111111111", None),
        // A hex authority is written only at or above 2^32.
        (
            card,
            "S-1-0x000100000000-21-",
            sid,
            "-1001",
            Some(LogFp::WinSid),
        ),
        (card, "S-1-0x0000ffffffff-21-", sid, "-1001", None),
        // A long integer fits in 64 bits, signed, and `blk_` makes it a
        // block id alone.
        (card, "bytes=", big, "", None),
        (card, "blk_-", ns, "", Some(LogFp::Int64)),
        (card, "blk_-", ms, "", None),
        (card, "blk_-", below_min, "", None),
        // A listed SSH name is one wherever it sits, but never with an email
        // label in its window. A name not on the list is an address.
        (email, "contact ", algo, "", Some(LogFp::SshAlgo)),
        (
            email,
            kex_list.as_str(),
            algo,
            ",ecdh-sha2-nistp256",
            Some(LogFp::SshAlgo),
        ),
        (email, "sshd[7]: email: ", algo, "", None),
        (email, "x mailto:", algo, "", None),
        (
            email,
            "see ",
            "aes512-gcm@openssh.com",
            " for details",
            None,
        ),
        (email, "kex: ", "chacha20-poly1305@openssh.co", "", None),
    ];
    let mut wrong = Vec::new();
    for (v, before, part, after, want) in rows {
        let text = format!("{before}{part}{after}");
        let m = before.len()..before.len() + part.len();
        let mut rows = logfp::Rows::default();
        let got = v.log_fp(&text, &m, Context::default(), &mut rows);
        if got != want {
            wrong.push(format!("{text}: {got:?}, want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A name in plain text gives a check the context a structured key of that
/// name does: camelCase and run-together names such as `creditCardNumber`,
/// `customer_cc` and `ccNum` anchor it either way, and for a region so does
/// an acronym's plural, as in `TFNs`.
#[cfg(feature = "scrub-json")]
#[test]
fn plain_text_and_a_key_find_the_same_sensitive_context() {
    use crate::sub::scrub::scrub::{Layers, RuleConfig, ScrubRules};
    let s = ScrubRules::builder()
        .layers(Layers::PII)
        .regions(["au"])
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let card = "4111111111111111";
    let mut scratch = s.scratch();
    let mut leaked = Vec::new();
    for (name, value) in [
        ("taxFileNumber", "123456782"),
        ("TaxFileNumber", "123 456 782"),
        ("customer_tfn", "123456782"),
        ("tfnNumber", "123456782"),
        ("TFNs", "123456782"),
        ("tfno", "123 456 782"),
        ("customerABNs", "51824753556"),
        ("abnNumber", "51824753556"),
        ("medicareCardNo", "2123456701"),
        ("creditCardNumber", card),
        ("CreditCardNumber", card),
        ("customer_cc", card),
        ("cardNumber", card),
        ("ccNum", card),
        ("\u{5361}\u{53f7}", card),
        ("\u{6211}\u{7684}\u{5361}\u{53f7}", card),
        ("\u{30ab}\u{30fc}\u{30c9}", card),
        ("\u{ce74}\u{b4dc}", card),
        (
            "\u{41d}\u{43e}\u{43c}\u{435}\u{440} \u{41a}\u{430}\u{440}\u{442}\u{44b}",
            card,
        ),
    ] {
        for text in [format!("{name}: {value}"), format!("x {name}={value} y")] {
            let mut report = s.report();
            let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            let out = out.map(|o| String::from_utf8(o).unwrap());
            if out.as_ref().is_none_or(|o| o.contains(value)) {
                leaked.push(format!("text {text}: {out:?}"));
            }
        }
        let mut record = serde_json::json!({ name: value });
        let mut report = s.report();
        let _ = s.scrub_value_with(&mut record, &mut scratch, &mut report);
        if record[name] == value {
            leaked.push(format!("key {name}"));
        }
    }
    assert!(leaked.is_empty(), "{leaked:#?}");
}

/// Each [`LogFp`] member a check would take is left alone and counted by
/// default, and checked as any other value once opted into, so a check that
/// needs an anchor finds a member only in a value anchored another way, as a
/// grouped card is. [`LogFp::DigitColumns`] is the other way round: checked
/// by default, as a row's widths can't prove a card isn't one, and left only
/// once skipped.
#[test]
fn each_log_fp_member_is_left_by_default_and_checked_once_opted_into() {
    use crate::sub::scrub::scrub::{FindKind, LogFp, RuleConfig, ScrubRules};
    let int = luhn_completed("411111111111111111");
    let rows: Vec<(LogFp, &str, String)> = vec![(
        LogFp::SshAlgo,
        "email",
        "kex: algorithm: curve25519-sha256@libssh.org".to_owned(),
    )];
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let fan = "Fan speeds ( 3000 4111 1111 1111 1111 3000 )";
    for (policy, masked) in [
        (rules.policy(), true),
        (rules.policy().skip_log_fp([LogFp::DigitColumns]), false),
        (rules.policy().skip_log_fp(LogFp::ALL), false),
        (
            rules
                .policy()
                .skip_log_fp([LogFp::DigitColumns])
                .log_fp([LogFp::DigitColumns]),
            true,
        ),
    ] {
        let s = policy.build().unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let out = s.scrub_text_with(fan.as_bytes(), &mut scratch, &mut report);
        assert_eq!(out.is_some(), masked, "{fan}");
        let kind = if masked {
            FindKind::Redacted
        } else {
            FindKind::LogFp
        };
        assert_eq!(report.count("credit-card", kind), 1, "{fan}");
    }
    // A row with two kinds of gap, or a word joined to its end, is no row,
    // so the card in it is masked even with DigitColumns skipped.
    let skipped = rules
        .policy()
        .skip_log_fp([LogFp::DigitColumns])
        .build()
        .unwrap();
    let (mut scratch, mut report) = (skipped.scratch(), skipped.report());
    for text in [
        "Fan speeds ( 3000 4111-1111-1111-1111 3000 3000 )",
        "Fan speeds ( 3000 4111 1111 1111 1111 3000rpm )",
    ] {
        let out = skipped.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert!(out.contains("[CREDIT_CARD_REDACTED]"), "{out}");
    }
    for (member, rule, text) in rows {
        let left = rules.policy().build().unwrap();
        let (mut scratch, mut report) = (left.scratch(), left.report());
        let out = left.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(out, None, "{member}: {text}");
        assert!(report.count(rule, FindKind::LogFp) > 0, "{member}: {text}");
        for opted in [vec![member], LogFp::ALL.to_vec()] {
            let checked = rules.policy().log_fp(opted).build().unwrap();
            let mut report = checked.report();
            let out = checked.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some(), "{member}: {text}");
            assert!(
                report.count(rule, FindKind::Redacted) > 0,
                "{member}: {text}"
            );
            assert_eq!(report.count(rule, FindKind::LogFp), 0, "{member}: {text}");
        }
    }
    // A card and its expiry in one run is no row of columns.
    let left = rules.policy().build().unwrap();
    let (mut scratch, mut report) = (left.scratch(), left.report());
    for text in [
        "card 4111 1111 1111 1111 1227",
        "card 4111 1111 1111 1111 12/27",
    ] {
        let out = left.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert!(out.contains("[CREDIT_CARD_REDACTED]"), "{out}");
    }
    // Sensitive context beats a member: a card key before a 13-digit epoch
    // or a 19-digit card masks it.
    let mut report = left.report();
    for text in ["card=1748503543012".to_owned(), format!("card={int}")] {
        let out = left.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert!(out.is_some(), "{text}");
    }
    // No check reads 10 digits starting with a 1 today, so epoch seconds
    // are told apart by value for the checks to come.
    assert_eq!(logfp::number("1764116553", false), Some(LogFp::Epoch));
    assert_eq!(logfp::number("2764116553", false), None);
    assert_eq!(logfp::number("1764116553123", false), Some(LogFp::EpochMs));
    assert_eq!(logfp::number("176411655312", false), None);
    assert_eq!(logfp::number("1764 1165 5312 3", false), None);
    assert_eq!(logfp::number("20240230", false), None);
    assert_eq!(logfp::number("20240229", false), Some(LogFp::Date8));
    // A number is bare only as a token of its own.
    for (text, want) in [
        ("t=1764116553", Some(LogFp::Epoch)),
        ("t=\"1764116553\"", Some(LogFp::Epoch)),
        ("t=1764116553.5", None),
        ("t=v1764116553", None),
        ("t=-1764116553", None),
    ] {
        let start = text.find('1').unwrap();
        let m = start..start + 10;
        assert_eq!(logfp::bare(text, &m, false), want, "{text}");
    }
    assert_eq!("epoch_ms".parse::<LogFp>(), Ok(LogFp::EpochMs));
    assert!("nope".parse::<LogFp>().is_err());
    // Config names a member as its name does.
    for &member in LogFp::ALL {
        let named = serde_json::to_string(&member).unwrap();
        assert_eq!(named, format!("\"{}\"", member.name()));
        assert_eq!(serde_json::from_str::<LogFp>(&named).unwrap(), member);
    }
}

/// A default exemption skips only a value that reads as the log artefact
/// itself, never one beside it: a key next to a checksum, a card beside its
/// expiry and CVV or after a card word, and a mailbox at an SSH domain are
/// all checked.
#[test]
fn a_log_fp_exemption_skips_only_the_artefact_itself() {
    use crate::sub::scrub::scrub::{FindKind, Layers, RuleConfig, ScrubRules, Scrubber};
    let secrets = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&RuleConfig::from_toml(crate::sub::scrub::scrub::GITLEAKS).unwrap())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let shown = |text: &str, out: Option<Vec<u8>>| {
        out.map_or_else(|| text.to_owned(), |o| String::from_utf8(o).unwrap())
    };
    let mut leaked = Vec::new();
    // Built here so no key-like literal sits in source.
    let key = &format!("{}{}", "9f8e7d6c5b4a3928", "1706f5e4d3c2b1a098765432");
    let text = format!("md5=ok api_key={key}");
    let (mut scratch, mut report) = (secrets.scratch(), secrets.report());
    let out = secrets.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
    if shown(&text, out).contains(key) || report.count("generic-api-key", FindKind::Redacted) == 0 {
        leaked.push(text.clone());
    }
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let mut scratch = s.scratch();
    for (text, gone) in [
        ("4111 1111 1111 1111 1227 123", "4111"),
        ("card 4111 1111 1111 1111 1234 5678", "4111"),
        ("contact bob@openssh.com today", "bob@"),
        ("mail root@libssh.org", "root@"),
        (
            "cipher chacha20-poly1305@openssh.com.4111111111111111 x",
            "chacha20",
        ),
    ] {
        let mut report = s.report();
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        if shown(text, out).contains(gone) {
            leaked.push(text.to_owned());
        }
    }
    assert!(leaked.is_empty(), "{leaked:#?}");
}

/// A word that anchors a check anywhere in a member's unit, the whole text
/// or a record's every name and value, leaves the member checked: an email
/// label for an SSH name and a card word for a row of columns, and a
/// credential's name for either.
#[test]
fn a_sensitive_word_anywhere_in_the_unit_leaves_no_member_exempt() {
    use crate::sub::scrub::scrub::{FindKind, RuleConfig, ScrubRules, Scrubber};
    let algo = "curve25519-sha256@libssh.org";
    let list = "alice.longname@example.com, bob.other@example.org, ";
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let skipped = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().skip_log_fp(LogFp::ALL).build())
        .unwrap();
    let fan = "Fan speeds ( 3000 4111 1111 1111 1111 3000 )";
    let mut wrong = Vec::new();
    let mut read = |s: &Scrubber, text: &[u8], value: &str, check: &str, kept: bool| {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let out = s.scrub_text_with(text, &mut scratch, &mut report);
        let out = out.unwrap_or_else(|| text.to_vec());
        let held = out.windows(value.len()).any(|w| w == value.as_bytes());
        if held != kept || (report.count(check, FindKind::LogFp) > 0) != kept {
            wrong.push(String::from_utf8_lossy(text).into_owned());
        }
    };
    read(&s, format!("kex: {algo}").as_bytes(), algo, "email", true);
    read(&skipped, fan.as_bytes(), "4111", "credit-card", true);
    for text in [
        format!("email: {list}{algo}"),
        format!("email= {list}{algo}"),
        format!("ts=1 \"email\": \"{list}{algo}"),
        format!("ts=1 'user_email' = {list}{algo}"),
        format!("note=email:{list}{algo}"),
        format!("ts=1 email=a@b.co kex : {list}{algo}"),
        format!("email: alice@example.com then ok=1 note: {algo}"),
        format!("kex: {algo} sender=ops"),
        format!("kex: {algo}\nmailbox full"),
    ] {
        read(&s, text.as_bytes(), algo, "email", false);
    }
    let invalid = [format!("kex: {algo} ").as_bytes(), &b"\xff mail"[..]].concat();
    read(&s, &invalid, algo, "email", false);
    read(
        &skipped,
        format!("{fan} card reader").as_bytes(),
        "4111",
        "credit-card",
        false,
    );
    // A credential's name at any word of a name, and text that looks like a
    // token, count as any other.
    for text in [
        format!("password_sha256=x kex: {algo}"),
        format!("[EMAIL_REDACTED] kex: {algo}"),
        format!("kex: {algo} [PASSWORD_REDACTED]"),
    ] {
        read(&s, text.as_bytes(), algo, "email", false);
    }
    let token = format!("[CREDIT_CARD_REDACTED] {fan}");
    read(&skipped, token.as_bytes(), "4111", "credit-card", false);
    #[cfg(feature = "xml")]
    {
        // A namespace's prefix and its declaration's URI are the record's too.
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (doc, kept) in [
            (format!("<r><kex>{algo}</kex></r>"), true),
            (
                format!("<sender:r xmlns:sender=\"urn:x\"><kex>{algo}</kex></sender:r>"),
                false,
            ),
            (
                format!("<r xmlns:mailbox=\"urn:x\"><mailbox:kex>{algo}</mailbox:kex></r>"),
                false,
            ),
            (
                format!("<r xmlns:a=\"urn:mail\"><kex>{algo}</kex></r>"),
                false,
            ),
        ] {
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            let out = out.map_or_else(|| doc.clone(), |o| String::from_utf8(o).unwrap());
            if out.contains(algo) != kept {
                wrong.push(doc);
            }
        }
    }
    #[cfg(feature = "scrub-json")]
    {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (record, kept) in [
            (serde_json::json!({ "kex": algo }), true),
            (serde_json::json!({ "note": "mail", "kex": algo }), false),
            (serde_json::json!({ "sender_id": 7, "kex": algo }), false),
            (
                serde_json::json!({ "kex": algo, "x": { "email": null } }),
                false,
            ),
        ] {
            let mut value = record.clone();
            s.scrub_value_with(&mut value, &mut scratch, &mut report);
            // A value scrubbed alone with its record reads the record's unit.
            let alone = s.scrub_record_field_with(
                &record,
                &["kex"],
                algo.as_bytes(),
                &mut scratch,
                &mut report,
            );
            if value.to_string().contains(algo) != kept || alone.is_none() != kept {
                wrong.push(record.to_string());
            }
        }
        // A field not in its record yet reads its own path and value as
        // well, as it does scrubbed without the record.
        let record = serde_json::json!({ "host": "x" });
        let mailbox = format!("kex: {algo}\nmailbox full");
        let reader = format!("{fan} card reader");
        for (s, path, value, needle, kept) in [
            (&s, &["kex"][..], algo, algo, true),
            (&s, &["kex"][..], mailbox.as_str(), algo, false),
            (&s, &["mailbox", "kex"][..], algo, algo, false),
            (&s, &["password_sha256", "kex"][..], algo, algo, false),
            (&skipped, &["fan"][..], fan, "4111", true),
            (&skipped, &["fan"][..], reader.as_str(), "4111", false),
            (&skipped, &["card_reader", "fan"][..], fan, "4111", false),
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let held = |out: Option<Vec<u8>>| {
                let out = out.unwrap_or_else(|| value.as_bytes().to_vec());
                out.windows(needle.len()).any(|w| w == needle.as_bytes())
            };
            let bytes = value.as_bytes();
            let field = s.scrub_field_with(path, bytes, &mut scratch, &mut report);
            let alone = s.scrub_record_field_with(&record, path, bytes, &mut scratch, &mut report);
            let (field, alone) = (held(field), held(alone));
            if field != kept || alone != kept {
                wrong.push(format!("{path:?} {value:?} field {field} alone {alone}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The character after a value is read from its first 4 bytes at most:
/// whole when they hold it, U+FFFD when they don't start one.
#[test]
fn the_character_after_a_value_is_read_from_4_bytes() {
    let cut = |s: &str, n: usize| s.as_bytes()[..n].to_vec();
    let face = "\u{1f600}";
    for (bytes, want) in [
        (Vec::new(), None),
        (b"x".to_vec(), Some('x')),
        ("\u{e9} rest".as_bytes().to_vec(), Some('\u{e9}')),
        (face.as_bytes().to_vec(), Some('\u{1f600}')),
        (format!("{face}x").into_bytes(), Some('\u{1f600}')),
        // Cut off before its last byte.
        (cut(face, 3), Some(char::REPLACEMENT_CHARACTER)),
        (cut("\u{e9}", 1), Some(char::REPLACEMENT_CHARACTER)),
        // A character that starts inside the 4 bytes and ends past them.
        (format!("a{face}").into_bytes(), Some('a')),
        ("abc\u{e9}".as_bytes().to_vec(), Some('a')),
        // Not UTF-8 at the first byte.
        (vec![0xff, b'a'], Some(char::REPLACEMENT_CHARACTER)),
        (vec![0x80], Some(char::REPLACEMENT_CHARACTER)),
    ] {
        assert_eq!(logfp::first_char(&bytes), want, "{bytes:?}");
    }
}

/// A digest is left only under a key, read whole, that names a digest, and
/// with no credential's name in its unit, at any word of any name. A name
/// with a colour sequence inside it is read whole. A value under a name, or after a flag, is read with it, as
/// `name=value` is.
#[test]
fn a_digest_needs_its_own_key_and_no_credential_beside_it() {
    use crate::sub::scrub::scrub::{FindKind, Layers, RuleConfig, ScrubRules};
    // Each past the generic rule's 3.5 bit entropy gate.
    let (a, b, h32) = (
        hex(0x9E37_79B9, 64),
        hex(0x7F4A_7C15, 64),
        hex(0x1405_7B7E, 32),
    );
    let s = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&RuleConfig::from_toml(crate::sub::scrub::scrub::GITLEAKS).unwrap())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    let mut read = |text: &str, value: &str, kept: bool| {
        report.clear();
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let held = out
            .as_deref()
            .is_none_or(|o| o.windows(value.len()).any(|w| w == value.as_bytes()));
        if held != kept || (report.count("generic-api-key", FindKind::LogFp) > 0) != kept {
            wrong.push(text.to_owned());
        }
    };
    let digest = format!("key_sha256={a}");
    read(&digest, &a, true);
    read(&format!("key_hash={h32}"), &h32, true);
    // Built from their codes, so no escape sits in the source.
    let esc = char::from(0x1b_u8);
    for text in [
        format!("{digest} pass{esc}[1mword"),
        format!("{digest} password=x"),
        format!("x-api-key: none, {digest}"),
        format!("{digest}\nAuthorization: none"),
        format!("password_sha256={b} {digest}"),
        format!("token_checksum={b} {digest}"),
        format!("[PASSWORD_REDACTED] {digest}"),
    ] {
        read(&text, &a, false);
    }
    // `api_hash` is a 32 hex digit credential, whatever spells its key.
    for text in [
        format!("API_HASH={h32}"),
        format!("api_hash: {h32}"),
        format!("apiHash=\"{h32}\""),
        format!("API Hash: {h32}"),
        format!("api hash={h32}"),
        format!("api\thash={h32}"),
        format!("Telegram API hash: {h32}"),
        format!("access hash: {h32}"),
    ] {
        read(&text, &h32, false);
    }
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for flag in ["--api-hash", "/api_hash", "-ApiHash"] {
        let out = s.scrub_argument_with(Some(flag), h32.as_bytes(), &mut scratch, &mut report);
        if out.is_none_or(|o| o.windows(h32.len()).any(|w| w == h32.as_bytes())) {
            wrong.push(format!("{flag} {h32}"));
        }
    }
    #[cfg(feature = "scrub-json")]
    for (record, kept) in [
        (serde_json::json!({ "api_hash": h32 }), false),
        (serde_json::json!({ "api": { "hash": h32 } }), false),
        (serde_json::json!({ "key_hash": h32 }), true),
    ] {
        let mut value = record.clone();
        s.scrub_value_with(&mut value, &mut scratch, &mut report);
        if value.to_string().contains(&h32) != kept {
            wrong.push(record.to_string());
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A key the gate says can't anchor a check anchors none, and one it says
/// can't name a count names none, read whole as [`Pii::keyed_by`] and
/// [`logfp::counts`] read it: in any case, with a colour sequence inside a
/// word, of two parts or three, with no region on and with `au`.
#[test]
fn a_key_the_gate_passes_over_anchors_nothing() {
    let parts = [
        "card", "Card", "cc", "pan", "PANs", "email", "Mail", "sender", "abn", "tfn", "TFNs",
        "Tax", "file", "number", "no", "medicare", "id", "Ids", "IDs", "count", "bytes", "user",
        "name", "host", "level", "msg", "ts", "ccnum", "cardNo", "x", "ID", "CC", "HTTP", "valid",
        "pid", "2", "t", "fn", "Numbers", "s", "es", "tf", "medi", "care",
    ];
    let thirds = ["number", "Numbers", "No", "s"];
    // Built from their codes, so no escape sits in the source.
    let esc = char::from(0x1b_u8);
    let mut wrong = Vec::new();
    for regions in [&[][..], &["au"][..]] {
        let checks = in_regions(regions).unwrap();
        let gate = Gate::new(&checks).unwrap();
        let mut passed = 0;
        let mut read = |key: String| {
            let may = gate.key_may(&key);
            if may.anchor && may.count {
                return;
            }
            passed += 1;
            let words = super::super::field::joined_words(&key);
            if (!may.count && logfp::counts(&words))
                || (!may.anchor && checks.iter().any(|c| c.keyed_by(&words)))
            {
                wrong.push(format!("{regions:?} {}", key.escape_debug()));
            }
        };
        for a in parts {
            let (first, rest) = a.split_at(1);
            let written = [
                a.to_owned(),
                a.to_uppercase(),
                format!("{first}{esc}[1m{rest}"),
            ];
            for a in &written {
                for b in parts {
                    for sep in ["", "_", "-", "."] {
                        read(format!("{a}{sep}{b}"));
                        for c in thirds {
                            read(format!("{a}{sep}{b}{sep}{c}"));
                        }
                    }
                }
            }
        }
        assert!(passed > 50, "{regions:?}: {passed}");
    }
    assert!(wrong.is_empty(), "{} keys: {wrong:?}", wrong.len());
}

/// A secret a value holds is masked under any name, after any flag and in any
/// record: each read of the value, alone and with its name, is scanned, and
/// what one read leaves never unmasks what another masks.
#[test]
fn a_name_never_hides_a_secret_its_value_holds() {
    use crate::sub::scrub::scrub::Scrubber;
    let h32 = hex(0x1405_7B7E, 32);
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let held =
        |out: Option<Vec<u8>>| out.is_none_or(|o| o.windows(32).any(|w| w == h32.as_bytes()));
    let pair = format!("api_hash={h32}");
    let mut wrong = Vec::new();
    for (path, value) in [
        (&["token_note"][..], pair.clone()),
        (&["author"], pair.clone()),
        (&["auth_info"], pair.clone()),
        (&["access", "log"], pair.clone()),
        (&["api_version"], format!("x_api_hash={h32}")),
        (&["keyring"], format!("apiHash={h32}")),
        (&["api", "hashes_for_the_session_x"], h32.clone()),
        (&["api"], format!("hash: {h32}")),
    ] {
        let out = s.scrub_field_with(path, value.as_bytes(), &mut scratch, &mut report);
        if held(out) {
            wrong.push(format!("{path:?} {value}"));
        }
    }
    let out = s.scrub_argument_with(
        Some("--auth-info"),
        pair.as_bytes(),
        &mut scratch,
        &mut report,
    );
    if held(out) {
        wrong.push(format!("--auth-info {pair}"));
    }
    #[cfg(feature = "scrub-json")]
    for record in [
        serde_json::json!({ "token_note": pair }),
        serde_json::json!({ "author": pair }),
    ] {
        let mut value = record.clone();
        s.scrub_value_with(&mut value, &mut scratch, &mut report);
        if value.to_string().contains(&h32) {
            wrong.push(record.to_string());
        }
    }
    {
        let raw = format!("{{\"auth_info\":\"{pair}\"}}");
        if held(s.scrub_json_with(raw.as_bytes(), &mut scratch, &mut report)) {
            wrong.push(raw);
        }
    }
    #[cfg(feature = "xml")]
    for doc in [
        format!("<r><author>{pair}</author></r>"),
        format!("<r a=\"1\"><token_note>{pair}</token_note></r>"),
    ] {
        if held(s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report)) {
            wrong.push(doc);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A digest's key is every word before it, so a `SHA256:` or `MD5:` prefix
/// is no digest after a key that names none, a credential's name set apart by
/// any separator, as in `client:key_hash`, leaves no digest exempt, and a
/// prefix after a credential's name hides nothing. A file's digest stays.
#[test]
fn a_digest_prefix_or_separator_never_beats_the_key() {
    use crate::sub::scrub::scrub::Scrubber;
    let (h32, h64) = (hex(0x1405_7B7E, 32), hex(0x9E37_79B9, 64));
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    for (text, value) in [
        (format!("api hash MD5:{h32}"), &h32),
        (format!("Telegram api hash SHA256:{h64}"), &h64),
        (format!("api SHA256:{h64}"), &h64),
        (format!("signing/key hash: {h32}"), &h32),
        (format!("client:key_hash={h32}"), &h32),
        (format!("api_hash=MD5:{h32}"), &h32),
        (format!("api_hash=SHA256:{h64}"), &h64),
        (format!("api_key=SHA256:{h64}"), &h64),
        (format!("token: sha256:{h64}"), &h64),
        (format!("api_hash = SHA256:{h64}"), &h64),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        if out.is_none_or(|o| o.windows(value.len()).any(|w| w == value.as_bytes())) {
            wrong.push(text);
        }
    }
    let file = format!("MD5:{h32}");
    let out = s.scrub_field_with(&["file_hash"], file.as_bytes(), &mut scratch, &mut report);
    if out.is_some() {
        wrong.push(file);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A card grouped by up to three spaces, tabs, dashes, dots or underscores a
/// gap is masked beside a card word, and one grouped by spaces or dashes
/// alone without one. An IBAN's gaps read the same. Dots alone anchor nothing.
#[test]
fn wide_gaps_hide_no_card() {
    use crate::sub::scrub::scrub::Scrubber;
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    for text in [
        "card 4111.1111.1111.1111".to_owned(),
        "card 4111  1111  1111  1111".to_owned(),
        "card 4111\t1111\t1111\t1111".to_owned(),
        "card 4111 - 1111 - 1111 - 1111".to_owned(),
        "card 4111_1111_1111_1111".to_owned(),
        "4111  1111  1111  1111".to_owned(),
        "4111 \u{2013} 1111 \u{2013} 1111 \u{2013} 1111".to_owned(),
        "IBAN GB82  WEST  1234  5698  7654  32".to_owned(),
        "IBAN GB82_WEST_1234_5698_7654_32".to_owned(),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let left = out.as_deref().map(String::from_utf8_lossy);
        if left
            .as_deref()
            .is_none_or(|o| o.chars().any(|c| decimal(c).is_some()))
        {
            wrong.push(format!("{text:?} -> {left:?}"));
        }
    }
    for text in ["build 4111.1111.1111.1111", "4111  1111 1111  1111"] {
        if s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .is_some()
        {
            wrong.push(format!("{text:?} masked"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A value is read under every key above it, under a sibling that names its
/// object's kind with an anchor word, and under the name of a name and value
/// pair. Card codes are credentials. A second scrub changes nothing.
#[cfg(feature = "scrub-json")]
#[test]
fn an_ancestor_a_kind_or_a_pair_name_anchors_a_value() {
    use serde_json::json;

    use crate::sub::scrub::scrub::Scrubber;
    const CARD: &str = "4242424242424242";
    let pass = hex(0x5EC2_E7A5, 20);
    let h32 = hex(0x1405_7B7E, 32);
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let rows: Vec<(Value, Vec<&str>)> = vec![
        (json!({ "card": { "number": CARD } }), vec![CARD]),
        (
            json!({ "card": { "number": 4_242_424_242_424_242_u64 } }),
            vec![CARD],
        ),
        (
            json!({ "card": { "number": "4242 4242 4242 4242" } }),
            vec!["4242 4242"],
        ),
        (json!({ "creditCard": { "pan": CARD } }), vec![CARD]),
        (json!({ "cc": { "num": CARD } }), vec![CARD]),
        (
            json!({ "payment_method": "card", "number": CARD }),
            vec![CARD],
        ),
        (
            json!({ "items": [{ "type": "card", "number": CARD }] }),
            vec![CARD],
        ),
        (
            json!({ "source": { "object": "card", "number": CARD, "cvc": "123" } }),
            vec![CARD, "123"],
        ),
        (
            json!({ "cvv2": "101", "cvc": "102", "cvc2": "103", "csc": "105",
                    "security_code": "106", "card_code": "107" }),
            vec!["101", "102", "103", "105", "106", "107"],
        ),
        (
            json!({ "card": { "cvc": "123", "exp": "12/29" } }),
            vec!["123"],
        ),
        (
            json!({ "env": [{ "name": "DB_PASSWORD", "value": pass }] }),
            vec![pass.as_str()],
        ),
        (
            json!({ "headers": [{ "name": "X-API-Key", "value": pass }] }),
            vec![pass.as_str()],
        ),
        (
            json!({ "Tags": [{ "Key": "password", "Value": pass }] }),
            vec![pass.as_str()],
        ),
        (
            json!({ "params": [{ "field": "card_number", "val": CARD }] }),
            vec![CARD],
        ),
        (
            json!({ "params": [{ "name": "api_hash", "value": h32 }] }),
            vec![h32.as_str()],
        ),
        (json!({ "params": [["api_hash", h32]] }), vec![h32.as_str()]),
        (
            json!([["api_hash", h32], ["card", CARD]]),
            vec![h32.as_str(), CARD],
        ),
    ];
    let mut wrong = Vec::new();
    for (record, secrets) in rows {
        let mut once = record.clone();
        s.scrub_value_with(&mut once, &mut scratch, &mut report);
        let text = once.to_string();
        if secrets.iter().any(|v| text.contains(v)) {
            wrong.push(format!("{record} -> {once}"));
        }
        let mut twice = once.clone();
        s.scrub_value_with(&mut twice, &mut scratch, &mut report);
        if twice != once {
            wrong.push(format!("{once} -> {twice}"));
        }
    }
    for record in [
        json!({ "env": [{ "name": "HOSTNAME", "value": "web01" }] }),
        json!({ "routes": [["GET", "/v1/items/4242"]] }),
        json!({ "type": "card", "status": "active", "count": "4242" }),
        json!({ "card": { "exp": "12/29", "brand": "visa" } }),
        // A customer, club or connection id, not a card code.
        json!({ "cid": "124cb22314bf4f519be84bce582e7a6b", "event": "ProcessRollup2" }),
    ] {
        let mut out = record.clone();
        s.scrub_value_with(&mut out, &mut scratch, &mut report);
        if out != record {
            wrong.push(format!("{record} changed to {out}"));
        }
    }
    {
        let raw = format!("{{\"card\":{{\"number\":\"{CARD}\"}}}}");
        let out = s.scrub_json_with(raw.as_bytes(), &mut scratch, &mut report);
        if out.is_none_or(|o| String::from_utf8_lossy(&o).contains(CARD)) {
            wrong.push(raw);
        }
    }
    #[cfg(feature = "xml")]
    {
        let doc = format!("<r><CreditCard><Number>{CARD}</Number><Cvc>123</Cvc></CreditCard></r>");
        let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
        let out = out.map(|o| String::from_utf8_lossy(&o).into_owned());
        if out
            .as_deref()
            .is_none_or(|o| o.contains(CARD) || o.contains(">123<"))
        {
            wrong.push(format!("{doc} -> {out:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A switch that starts a credential term names that term whether or not
/// the AU region is on, so `--medicare` reads as a `medicaretoken` term.
/// Only a card word keeps its own name.
#[test]
fn an_au_word_switch_names_the_credential_term_it_starts() {
    use crate::sub::scrub::scrub::{GITLEAKS, RuleConfig, ScrubRules};
    const SECRET: &str = "hunter2Zx9";
    let mut wrong = Vec::new();
    for regions in [&[][..], &["au"][..]] {
        let s = ScrubRules::builder()
            .regions(regions.iter().copied())
            .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
            .and_then(|rules| {
                let terms = super::super::field::CredentialMatcher::new(["medicaretoken"]);
                rules.policy().credential_terms(terms.unwrap()).build()
            })
            .unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (flag, arg) in [
            (Some("--medicare"), SECRET.to_owned()),
            (None, format!("--medicare={SECRET}")),
        ] {
            let out = s.scrub_argument_with(flag, arg.as_bytes(), &mut scratch, &mut report);
            if out.is_none_or(|o| o.windows(SECRET.len()).any(|w| w == SECRET.as_bytes())) {
                wrong.push(format!("{regions:?} {flag:?} {arg}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Text spelled as a token grippo writes is any other text: its words anchor
/// and what follows is read. A flag names its argument as a key names its
/// value, and short card and TFN labels anchor.
#[test]
fn token_spellings_flags_and_short_labels_anchor() {
    use crate::sub::scrub::scrub::{GITLEAKS, RuleConfig, ScrubRules};
    const CARD: &str = "4111111111111111";
    let s = ScrubRules::builder()
        .regions(["au"])
        .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    for (text, value) in [
        ("[CREDIT_CARD_REDACTED] 4111111111111111", CARD),
        ("[card_REDACTED] 4111111111111111", CARD),
        ("ccnum=4111111111111111", CARD),
        ("cardno: 4111111111111111", CARD),
        ("Tax File No: 123 456 782", "123 456 782"),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        if out.is_none_or(|o| o.windows(value.len()).any(|w| w == value.as_bytes())) {
            wrong.push(text.to_owned());
        }
    }
    for (flag, arg) in [
        (Some("--card-number"), CARD.to_owned()),
        (None, format!("--card-number={CARD}")),
    ] {
        let out = s.scrub_argument_with(flag, arg.as_bytes(), &mut scratch, &mut report);
        if out.is_none_or(|o| o.windows(CARD.len()).any(|w| w == CARD.as_bytes())) {
            wrong.push(format!("{flag:?} {arg}"));
        }
    }
    // A token one check writes, read by another, as a second scrub reads it.
    for text in [
        "chacha20-poly1305@openssh.com Fan speeds ( 3000 4111 1111 1111 1111 3000 ) ",
        "[CREDIT_CARD_REDACTED] card chacha20-poly1305@openssh.com 4111111111111111 ",
        "card chacha20-poly1305@openssh.com 4111111111111111 Fan speeds ( 3000 4111 1111 1111 1111 3000 ) ",
    ] {
        let once = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let once = once.unwrap_or_else(|| text.as_bytes().to_vec());
        if s.scrub_text_with(&once, &mut scratch, &mut report)
            .is_some()
        {
            wrong.push(text.to_owned());
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A record's every value reads the tokens its other values write, wherever
/// they sit, as a second scrub reads them: jc's parsed `authorized_keys`
/// records hold an OpenSSH key type ending `@openssh.com` beside a mailbox
/// comment, so the key type is masked once the comment is, and each record
/// scrubs again unchanged. As parser fields, a key type followed by a byte
/// that isn't UTF-8 takes the byte path, which settles the same way.
#[test]
fn a_record_reads_the_tokens_every_field_writes() {
    use crate::scrub::Scrubber;
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let path = "tests/fixtures/generic/authorized_keys--key-type-names.json";
    let bytes = crate::shared_tests::corpus::file_bytes("jc", path);
    let records: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    let paired = records.iter().filter(|r| {
        let at = |k: &str| r[k].as_str().is_some_and(|v| v.contains('@'));
        at("type") && at("comment")
    });
    assert!(
        paired.count() > 0,
        "no record pairs an @ key type with a mailbox"
    );
    let mut wrong = Vec::new();
    for record in &records {
        let raw = serde_json::to_vec(record).unwrap();
        let once = s.scrub_json_with(&raw, &mut scratch, &mut report);
        let once = once.unwrap_or(raw);
        let twice = s.scrub_json_with(&once, &mut scratch, &mut report);
        let out = String::from_utf8_lossy(&once);
        if out.contains('@') || twice.is_some() {
            wrong.push(format!("{out} -> {twice:?}"));
        }
        #[cfg(feature = "parse")]
        {
            use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint};
            let values: Vec<(&str, Vec<u8>)> = record
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| {
                    let mut bytes = value.as_str().unwrap_or_default().as_bytes().to_vec();
                    if name == "type" {
                        bytes.extend_from_slice(b" \xff");
                    }
                    (name.as_str(), bytes)
                })
                .collect();
            let mut fields = Fields::new();
            for (name, bytes) in &values {
                fields.field(name, FieldValue::borrowed(bytes, Hint::Text));
            }
            s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
            let out: Vec<Vec<u8>> = fields.iter().map(|(_, v)| v.bytes.to_vec()).collect();
            let kept = out.iter().any(|v| v.ends_with(b" \xff"));
            let again = s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
            if !kept || out.iter().any(|v| v.contains(&b'@')) || again {
                let out = String::from_utf8_lossy(&out.concat()).into_owned();
                wrong.push(format!("fields {out} -> {again}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A card each token anchors only once the card before it is masked takes a
/// run of the card check each. Past the last run every candidate the check
/// confirms is masked, one no word anchors included, and a second scrub
/// changes nothing.
#[test]
fn a_chain_of_cards_past_the_last_run_is_masked_whole() {
    use crate::sub::scrub::scrub::{FindKind, Scrubber};
    const CARDS: [&str; 5] = [
        "5555555555554444",
        "4012888888881881",
        "5105105105105100",
        "6011111111111117",
        "4111111111111111",
    ];
    const FAR: &str = " then the order moved to another queue for a later look, ref ";
    let text = format!(
        "4111 1111 1111 1111 {}{FAR}4532015112830366",
        CARDS.join(" ")
    );
    let s = Scrubber::new(&crate::sub::scrub::scrub::RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let once = s
        .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
        .unwrap();
    let once = String::from_utf8(once).unwrap();
    let token = "[CREDIT_CARD_REDACTED]";
    assert_eq!(once, format!("{}{FAR}{token}", [token; 6].join(" ")));
    assert_eq!(report.count("credit-card", FindKind::Redacted), 7);
    assert_eq!(
        s.scrub_text_with(once.as_bytes(), &mut scratch, &mut report),
        None
    );
    // Short of the last run, a card nothing anchors stays.
    let short = format!("4111 1111 1111 1111 {}{FAR}4532015112830366", CARDS[0]);
    let out = s
        .scrub_text_with(short.as_bytes(), &mut scratch, &mut report)
        .unwrap();
    assert!(
        String::from_utf8(out)
            .unwrap()
            .ends_with("ref 4532015112830366")
    );
}

/// The `fp_estimate` docs/scrub.md gives a member once checked: Luhn over
/// millisecond epochs, 0.100.
#[test]
fn log_fp_pass_rates_match_the_docs() {
    let (mut n, mut pass) = (0_u32, 0_u32);
    for i in 0..100_000_u64 {
        n += 1;
        pass += u32::from(luhn(&(1_700_000_000_000 + i * 7_919).to_string()));
    }
    let ms = f64::from(pass) / f64::from(n);
    assert!((ms - 0.100).abs() < 0.005, "{ms}");
}

/// The share of random digit runs each AU check passes, as docs/scrub.md
/// gives it: ABN 1 in 99, ACN 1 in 10, TFN 1 in 11 (1 in 4 at 8 digits) and
/// Medicare 1 in 22.
#[test]
fn au_pass_rates_match_the_docs() {
    // splitmix64, so the runs are the same every time.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut digit = move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        u8::try_from((z ^ (z >> 31)) % 10).unwrap()
    };
    for (check, len, one_in) in [
        ("au-abn", 11, 99.0),
        ("au-acn", 9, 10.0),
        ("au-tfn", 9, 11.0),
        ("au-tfn", 8, 4.03),
        ("au-medicare", 10, 22.0),
    ] {
        let row = row(check).row;
        let Find::Number(number) = &row.find else {
            panic!("{check} is a number");
        };
        let n = 400_000_u32;
        let pass: u32 = (0..n)
            .map(|_| {
                u32::from(
                    number
                        .check
                        .passes(&(0..len).map(|_| digit()).collect::<Vec<_>>()),
                )
            })
            .sum();
        let got = f64::from(n) / f64::from(pass);
        assert!(
            (got / one_in - 1.0).abs() < 0.05,
            "{len} digits: 1 in {got}"
        );
    }
}

/// A secret rule's find that is a digest named as one is left alone by
/// default and redacted once [`LogFp::Digest`] is opted into, for a rule
/// whose config sets `logFpDigest` only. A provider's rule, whatever its id,
/// never has a find skipped.
#[test]
fn a_digest_named_as_one_is_left_by_default() {
    use crate::sub::scrub::scrub::{FindKind, Layers, LogFp, RuleConfig, ScrubRules};
    // One regex as a rule marked generic and as two providers' own, one
    // with `generic` in its id.
    let regex = r"'''(?i)\w*(?:key|auth|md5|sha|hash|print)\w*[=:] ?(?:SHA256:|MD5:)?([0-9a-z+/!]{8,128})'''";
    let config = RuleConfig::from_toml(&format!(
        "[[rules]]\nid = \"t\"\nregex = {regex}\nsecretGroup = 1\nlogFpDigest = true\n\
         [[rules]]\nid = \"acme-token\"\nregex = {regex}\nsecretGroup = 1\n\
         [[rules]]\nid = \"acme-generic-token\"\nregex = {regex}\nsecretGroup = 1\n"
    ))
    .unwrap();
    let rules = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .unwrap();
    let hex40 = "3a0682b1fe6a1e4d30d7ab0e86c0a6fe3e4e1c5a";
    let hex64 = format!("{hex40}{}", &hex40[..24]);
    let hex32 = &hex40[..32];
    let ssh = "uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
    for text in [
        format!("AuthenticodeHashData={hex40}"),
        format!("keySha256: {hex64}"),
        format!("md5sum={hex32}"),
        format!("fingerprint: SHA256:{ssh}"),
    ] {
        let left = rules.policy().build().unwrap();
        let (mut scratch, mut report) = (left.scratch(), left.report());
        let _ = left.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(report.count("t", FindKind::LogFp), 1, "{text}");
        assert_eq!(report.count("acme-token", FindKind::Redacted), 1, "{text}");
        assert_eq!(
            report.count("acme-generic-token", FindKind::Redacted),
            1,
            "{text}"
        );
        let checked = rules.policy().log_fp([LogFp::Digest]).build().unwrap();
        let mut report = checked.report();
        let _ = checked.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(report.count("t", FindKind::Redacted), 1, "{text}");
    }
    // No digest part, a value no whole digest of the named algorithm, or a
    // name whose other parts read as a credential: each is a key.
    let s = rules.policy().build().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for text in [
        format!("api_key={hex40}"),
        "authkey: SHA256:hunter2pass".to_owned(),
        "md5=hunter2pass!".to_owned(),
        format!("md5={}", &hex40[..30]),
        format!("md5={hex64}"),
        format!("hashes={hex40}"),
        format!("api_key_sha256={hex64}"),
        format!("x_md5_token={hex32}"),
        format!("api_key: SHA256:{ssh}"),
        format!("md5sum={hex32}-4111111111111111"),
    ] {
        report.clear();
        let _ = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(report.count("t", FindKind::Redacted), 1, "{text}");
    }
    // The bundled generic rule sets the flag, and only it.
    let bundled = RuleConfig::from_toml(crate::sub::scrub::scrub::GITLEAKS).unwrap();
    let flagged: Vec<&str> = bundled
        .rules
        .iter()
        .filter(|r| r.log_fp_digest)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(flagged, ["generic-api-key"]);
}

/// PII set in text that looks like a [`LogFp`] member, the member's token
/// whole or malformed, with a sensitive label in several spellings and
/// places or none. With a label the value is masked, end to end too. With
/// none, a check skips the value only when its token is the member whole,
/// and a sensitive word anywhere in the text leaves no member skipped.
/// `PROPTEST_CASES` sets the cases, 2,000 when unset.
mod log_fp_props {
    use std::sync::LazyLock;

    use proptest::prelude::*;
    use proptest::test_runner::FailurePersistence;

    use super::*;
    use crate::sub::scrub::scrub::{FindKind, RuleConfig, Scrubber};

    static SCRUBBER: LazyLock<Scrubber> =
        LazyLock::new(|| Scrubber::new(&RuleConfig::default()).unwrap());
    static CHECKS: LazyLock<Vec<Pii>> = LazyLock::new(|| defaults().unwrap());

    /// splitmix64, so one seed rebuilds a case.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
        }

        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[self.below(items.len())]
        }

        fn digits(&mut self, n: usize) -> String {
            (0..n)
                .map(|_| char::from(b'0' + self.pick(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])))
                .collect()
        }
    }

    /// A card's label in the spellings logs write it, each set right before
    /// what it labels.
    const CARD_LABELS: [&str; 6] = [
        "card ",
        "Card No: ",
        "creditCardNumber=",
        "cc_num: ",
        "PAN ",
        "\"card_number\":\"",
    ];
    const EMAIL_LABELS: [&str; 4] = ["email: ", "mailto:", "Email=", "\"email\":\""];

    /// One case: the text, the value's span in it, the check and the member
    /// its token is when whole.
    struct Case {
        text: String,
        value: Range<usize>,
        check: &'static str,
        member: LogFp,
    }

    /// `before`, the value and `after` as one text.
    fn case(before: &str, value: &str, after: &str, check: &'static str, member: LogFp) -> Case {
        Case {
            text: format!("{before}{value}{after}"),
            value: before.len()..before.len() + value.len(),
            check,
            member,
        }
    }

    /// A Luhn-valid card of `n` digits starting `lead`.
    fn card(rng: &mut Rng, lead: &str, n: usize) -> String {
        luhn_completed(&format!("{lead}{}", rng.digits(n - lead.len() - 1)))
    }

    /// One of `labels` when `labelled`, short enough that its word sits in
    /// the 30 characters a check reads before the value with `between`
    /// written after it, else nothing.
    fn label(
        rng: &mut Rng,
        labelled: bool,
        labels: &[&'static str],
        between: &str,
    ) -> &'static str {
        let room = PROXIMITY.saturating_sub(between.chars().count());
        let fits: Vec<&str> = labels.iter().copied().filter(|l| l.len() <= room).collect();
        if !labelled || fits.is_empty() {
            return "";
        }
        rng.pick(&fits)
    }

    /// A value in a member's token, whole when `whole`, behind one of
    /// `labels` when `labelled`. `false` with the case when no label fits.
    fn build(rng: &mut Rng, whole: bool, labelled: bool) -> (Case, bool) {
        let near = ["4", "x", "_", "Z"];
        let built = match rng.below(5) {
            0 => {
                let ms = card(rng, "17", 13);
                let after = if whole {
                    " next"
                } else {
                    rng.pick(&[".5", "-1"])
                };
                let before = if whole {
                    "ts="
                } else {
                    rng.pick(&["ts=4-", "id/", "v."])
                };
                let label = label(rng, labelled, &CARD_LABELS, before);
                (
                    case(
                        &format!("{label}{before}"),
                        &ms,
                        after,
                        "credit-card",
                        LogFp::EpochMs,
                    ),
                    label,
                )
            }
            1 => {
                let c = card(rng, "4", 16);
                let grouped = format!("{} {} {} {}", &c[..4], &c[4..8], &c[8..12], &c[12..]);
                let dashed = grouped.replace(' ', "-");
                let (value, after) = match (whole, rng.below(2)) {
                    (true, _) => (grouped, " 3000 )"),
                    (false, 0) => (dashed, " 3000 3000 )"),
                    (false, _) => (grouped, " 3000rpm )"),
                };
                let label = label(rng, labelled, &CARD_LABELS, "( 3000 ");
                let before = format!("Fan speeds {label}( 3000 ");
                (
                    case(&before, &value, after, "credit-card", LogFp::DigitColumns),
                    label,
                )
            }
            2 => {
                let c = card(rng, "4", 16);
                let value = format!("{}-{}", &c[..4], &c[4..]);
                let before = if whole {
                    "{a1b2c3d4-e5f6-a7b8-".to_owned()
                } else {
                    format!("{{{}a1b2-3d4-e5f6-a7b8-", rng.pick(&near))
                };
                let label = label(rng, labelled, &CARD_LABELS, &before);
                let before = format!("{label}{before}");
                (
                    case(&before, &value, "}", "credit-card", LogFp::UuidTail),
                    label,
                )
            }
            3 => {
                // Each part a sub-authority: no leading zero, and it fits 32 bits.
                let c = loop {
                    let c = card(rng, "4", 16);
                    if c.as_bytes()[10] != b'0' && c[..10].parse::<u32>().is_ok() {
                        break c;
                    }
                };
                let value = format!("{}-{}", &c[..10], &c[10..]);
                let (before, after) = if whole {
                    ("S-1-5-21-", "-1001")
                } else {
                    rng.pick(&[
                        ("S-1-05-21-", "-1001"),
                        ("S-1-4294967296-21-", "-1001"),
                        ("S-1-0x000000000005-21-", "-1001"),
                        ("_S-1-5-21-", "-1001"),
                        ("S-1-5-21-", "-1001.5"),
                    ])
                };
                let label = label(rng, labelled, &CARD_LABELS, before);
                let before = format!("{label}{before}");
                (
                    case(&before, &value, after, "credit-card", LogFp::WinSid),
                    label,
                )
            }
            _ => {
                let algo = rng.pick(&[
                    "chacha20-poly1305@openssh.com",
                    "curve25519-sha256@libssh.org",
                    "hmac-sha2-256-etm@openssh.com",
                ]);
                let value = if whole {
                    algo.to_owned()
                } else {
                    [
                        format!("{algo}x"),
                        format!("x{algo}"),
                        algo.replace("openssh.com", "openssh.co")
                            .replace("libssh.org", "libssh.net"),
                    ][rng.below(3)]
                    .clone()
                };
                let after = if whole { "" } else { ".4111" };
                let label = label(rng, labelled, &EMAIL_LABELS, "kex,");
                let before = format!("{label}kex,");
                (case(&before, &value, after, "email", LogFp::SshAlgo), label)
            }
        };
        (built.0, !built.1.is_empty())
    }

    fn cases() -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2_000)
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: cases(),
            failure_persistence: None::<Box<dyn FailurePersistence>>,
            ..ProptestConfig::default()
        })]
        #[test]
        fn a_value_is_skipped_only_as_a_whole_member_with_no_label(seed in any::<u64>()) {
            let mut rng = Rng(seed);
            let (whole, wants_label) = (rng.below(2) == 0, rng.below(2) == 0);
            let (c, labelled) = build(&mut rng, whole, wants_label);
            let check = CHECKS.iter().find(|p| p.id() == c.check).unwrap();
            let mut rows = logfp::Rows::default();
            let got = check.log_fp(&c.text, &c.value, Context::default(), &mut rows);
            let shown = &c.text[c.value.clone()];
            if labelled {
                prop_assert_eq!(got, None, "labelled: {}", c.text);
                let s = &*SCRUBBER;
                let (mut scratch, mut report) = (s.scratch(), s.report());
                let out = s
                    .scrub_text_with(c.text.as_bytes(), &mut scratch, &mut report)
                    .map_or_else(|| c.text.clone(), |o| String::from_utf8(o).unwrap());
                prop_assert!(!out.contains(shown), "kept {}: {}", shown, out);
            } else if whole {
                prop_assert_eq!(got, Some(c.member), "whole: {}", c.text);
            } else {
                prop_assert_ne!(got, Some(c.member), "malformed: {}", c.text);
            }
        }

        #[test]
        fn a_sensitive_word_anywhere_in_the_unit_turns_every_exemption_off(seed in any::<u64>()) {
            let mut rng = Rng(seed);
            // A credential's name leaves every member checked, and a check's
            // own words its own.
            let (c, own) = if rng.below(7) == 0 {
                (digest(&mut rng), &[][..])
            } else {
                let c = build(&mut rng, true, false).0;
                let own = match c.check {
                    "credit-card" => &CARD_FORMS[..],
                    _ => &EMAIL_FORMS[..],
                };
                (c, own)
            };
            let words: Vec<&str> = own.iter().chain(&CREDENTIAL_FORMS).copied().collect();
            let (word, at) = (rng.pick(&words), rng.below(3));
            let with = match at {
                0 => format!("{word} {}", c.text),
                1 => format!("{} {word}", c.text),
                _ => format!("{}\n{word}", c.text),
            };
            // A credential word before a digest can open a generic match that
            // takes the digest in, which a stopword such as `check` then keeps.
            let swallowed = at == 0 && c.member == LogFp::Digest;
            let s = &EXEMPT[usize::from(c.check == "generic-api-key")];
            let value = &c.text[c.value.clone()];
            let read = |text: &str| {
                let (mut scratch, mut report) = (s.scratch(), s.report());
                let out = s
                    .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                    .map_or_else(|| text.to_owned(), |o| String::from_utf8(o).unwrap());
                (out.contains(value), report.count(c.check, FindKind::LogFp) > 0)
            };
            let (kept, exempt) = read(&c.text);
            let sure = matches!(c.member, LogFp::SshAlgo | LogFp::DigitColumns | LogFp::Digest);
            prop_assert!(!sure || (kept && exempt), "not exempt: {}", c.text);
            let (kept_with, exempt_with) = read(&with);
            prop_assert!(!exempt_with, "exempt: {}", with);
            prop_assert!(!exempt || !kept_with || swallowed, "kept: {}", with);
            // In a record, the word in another field's name or value.
            #[cfg(feature = "scrub-json")]
            {
                let mut record = serde_json::json!({ "msg": c.text });
                let fields = record.as_object_mut().unwrap();
                if rng.below(2) == 0 {
                    fields.insert(word.to_owned(), "x".into());
                } else {
                    fields.insert("note".to_owned(), word.into());
                }
                let (mut scratch, mut report) = (s.scratch(), s.report());
                s.scrub_value_with(&mut record, &mut scratch, &mut report);
                prop_assert_eq!(report.count(c.check, FindKind::LogFp), 0, "{}", record);
                let msg = record["msg"].as_str().unwrap_or_default();
                prop_assert!(!exempt || !msg.contains(value), "kept: {}", record);
            }
        }

        #[test]
        fn a_token_counts_as_one_character_whatever_its_rule_id(seed in any::<u64>()) {
            let mut rng = Rng(seed);
            let (rule, hashed) = (rng.below(IDS), rng.below(2) == 1);
            let secret: String = (0..8)
                .map(|_| rng.pick(&['a', 'k', 'q', 'z', '0', '7', '9']))
                .collect();
            // Up to 24 blanks keep the card word in the window once the token
            // counts as one character, however long it is written.
            let text = format!(
                "pan k{rule}q_{secret}{} 4111111111111111 end",
                " ".repeat(rng.below(25))
            );
            let s = &TOKENS.1[usize::from(hashed)];
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s
                .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                .map_or_else(|| text.clone(), |o| String::from_utf8(o).unwrap());
            prop_assert!(!out.contains("4111111111111111"), "{:?}: {}", TOKENS.0[rule], out);
            prop_assert!(!out.contains(&secret), "{}", out);
        }
    }

    /// How many rule ids [`TOKENS`] builds.
    const IDS: usize = 12;

    /// Rule ids of random letters, digits, punctuation and letters outside
    /// ASCII, rule `i` finding `k<i>q_` and 8 more, with a scrubber over them
    /// that masks and one that hashes.
    static TOKENS: LazyLock<(Vec<String>, [Scrubber; 2])> = LazyLock::new(|| {
        use std::fmt::Write as _;

        use crate::sub::scrub::scrub::{HashKey, Redaction, ScrubRules};
        let mut rng = Rng(0x9E37_79B9);
        let chars = [
            'a', 'z', 'Q', '0', '9', '.', '/', '+', '-', '_', '~', '@', '\u{e9}', '\u{43a}',
            '\u{3042}',
        ];
        let ids: Vec<String> = (0..IDS)
            .map(|i| {
                let tail: String = (0..=rng.below(8)).map(|_| rng.pick(&chars)).collect();
                format!("r{i}x{tail}")
            })
            .collect();
        let mut toml = String::new();
        for (i, id) in ids.iter().enumerate() {
            let _ = writeln!(
                toml,
                "[[rules]]\nid = \"{id}\"\nregex = '''k{i}q_[a-z0-9]{{8}}'''\nkeywords = [\"k{i}q_\"]"
            );
        }
        let rules = ScrubRules::builder()
            .build(&RuleConfig::from_toml(&toml).unwrap())
            .unwrap();
        let key = HashKey::new(*b"token-window-key-16").unwrap();
        let scrubbers = [
            rules.policy().build().unwrap(),
            rules
                .policy()
                .redaction(Redaction::Hash(key))
                .build()
                .unwrap(),
        ];
        (ids, scrubbers)
    });

    /// Credential names written each way a name is: snake, camel, kebab,
    /// plural, abbreviated, namespaced, and as one word of a longer name.
    const CREDENTIAL_FORMS: [&str; 11] = [
        "password",
        "apiToken",
        "x-api-key",
        "passwords",
        "pwd",
        "auth:token",
        "client.secret",
        "token=x",
        "Authorization:",
        "password_sha256",
        "token_checksum",
    ];
    /// A check's words written each way a name is.
    const CARD_FORMS: [&str; 7] = [
        "card",
        "creditCardNumber",
        "cc_num",
        "cards",
        "PAN",
        "x:card",
        "billing.card",
    ];
    const EMAIL_FORMS: [&str; 7] = [
        "email",
        "userEmail",
        "user_email",
        "emails",
        "mailto",
        "x:email",
        "contact.email",
    ];

    /// Words the bundled generic rule skips a find holding.
    const STOPWORDS: [&str; 4] = ["000000", "aaaaaa", "dead", "feed"];

    /// Shannon entropy in bits a character, as the generic rule's 3.5 gate
    /// reads it.
    fn entropy(text: &str) -> f64 {
        let mut counts = [0_u32; 16];
        for c in text.chars() {
            counts[usize::try_from(c.to_digit(16).unwrap()).unwrap()] += 1;
        }
        let n = f64::from(u32::try_from(text.len()).unwrap());
        counts
            .iter()
            .filter(|&&k| k > 0)
            .map(|&k| -(f64::from(k) / n) * (f64::from(k) / n).log2())
            .sum()
    }

    /// A digest the bundled generic rule finds, named as one.
    fn digest(rng: &mut Rng) -> Case {
        let hex = loop {
            let hex: String = (0..64)
                .map(|_| char::from_digit(u32::try_from(rng.below(16)).unwrap(), 16).unwrap())
                .collect();
            if !STOPWORDS.iter().any(|w| hex.contains(w)) && entropy(&hex) > 3.6 {
                break hex;
            }
        };
        let name = rng.pick(&[
            "key_sha256=",
            "keySha256: ",
            "checksum_key=",
            "key_digest=",
            "key sha256=",
            "key\tsha256=",
            "Key Fingerprint: ",
        ]);
        case(name, &hex, "", "generic-api-key", LogFp::Digest)
    }

    /// A policy over the default checks and one over the bundled secret
    /// rules, each skipping every member.
    static EXEMPT: LazyLock<[Scrubber; 2]> = LazyLock::new(|| {
        use crate::sub::scrub::scrub::{Layers, ScrubRules};
        let pii = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| rules.policy().skip_log_fp(LogFp::ALL).build())
            .unwrap();
        let secrets = ScrubRules::builder()
            .layers(Layers::SECRET)
            .build(&RuleConfig::from_toml(crate::sub::scrub::scrub::GITLEAKS).unwrap())
            .and_then(|rules| rules.policy().skip_log_fp(LogFp::ALL).build())
            .unwrap();
        [pii, secrets]
    });
}

/// Properties of every read of a value and of a second scrub.
mod read_props {
    use std::sync::LazyLock;

    use proptest::prelude::*;
    use proptest::test_runner::FailurePersistence;

    use super::hex;
    use crate::sub::scrub::scrub::Scrubber;

    static SCRUBBER: LazyLock<Scrubber> = LazyLock::new(|| Scrubber::bundled().unwrap());

    /// The generic rule's keywords, words its stopwords and match allowlist
    /// hold, and names its allowlist leaves.
    const KEYWORDS: [&str; 7] = [
        "access", "api", "auth", "key", "secret", "token", "password",
    ];
    const STOPS: [&str; 9] = [
        "note", "info", "log", "hash", "version", "id", "ring", "name", "file",
    ];
    const LEFT: [&str; 6] = [
        "author",
        "api_version",
        "keyring",
        "access_id",
        "csrf_token",
        "public_token",
    ];
    /// Keys a value can hold before its secret, and what sets them apart.
    const INNER: [&str; 6] = [
        "api_hash",
        "apiHash",
        "api_key",
        "x_api_hash",
        "mytoken",
        "secret",
    ];
    const SEPS: [&str; 4] = ["=", ": ", ":", "=\""];

    /// Anchor words that are no credential term, so the PII checks alone
    /// read a value under them, and keys that name nothing.
    const ANCHORS: [&str; 6] = ["card", "cc", "pan", "visa", "amex", "cardno"];
    const CHILDREN: [&str; 5] = ["number", "value", "num", "details", "v"];
    /// Values each check confirms, grouped and not, and values none does.
    const PII_VALUES: [&str; 7] = [
        "4242424242424242",
        "4242 4242 4242 4242",
        "5555555555554444",
        "4242424242424241",
        "card ending 4242",
        "12345",
        "hello world",
    ];

    fn cases() -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2_000)
    }

    /// Whether `out`, a scrub's output, still holds `secret`.
    fn holds(out: Option<&[u8]>, original: &str, secret: &str) -> bool {
        out.map_or_else(
            || original.contains(secret),
            |o| o.windows(secret.len()).any(|w| w == secret.as_bytes()),
        )
    }

    /// A value under a key below an anchor word, at any depth, or beside a
    /// sibling naming that word as its object's kind, is masked exactly as
    /// under the word alone, for every word, key and value here.
    #[test]
    fn an_ancestor_anchor_masks_as_its_own_key_does() {
        let s = &*SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut wrong = Vec::new();
        for w in ANCHORS {
            for c in CHILDREN {
                for v in PII_VALUES {
                    let own = s.scrub_field_with(&[w], v.as_bytes(), &mut scratch, &mut report);
                    for path in [vec![w, c], vec![w, "data", c], vec!["event", w, c]] {
                        let under =
                            s.scrub_field_with(&path, v.as_bytes(), &mut scratch, &mut report);
                        if under != own {
                            wrong.push(format!("{path:?} {v}"));
                        }
                    }
                    #[cfg(feature = "scrub-json")]
                    {
                        let mut leaf = |mut record: serde_json::Value, at: &[&str]| {
                            s.scrub_value_with(&mut record, &mut scratch, &mut report);
                            at.iter().fold(record, |r, k| r[*k].clone())
                        };
                        let own = leaf(serde_json::json!({ w: v }), &[w]);
                        let nested = leaf(serde_json::json!({ w: { c: v } }), &[w, c]);
                        let kind = leaf(serde_json::json!({ "type": w, c: v }), &[c]);
                        if nested != own || kind != own {
                            wrong.push(format!("record {w} {c} {v}: {own} {nested} {kind}"));
                        }
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} wrong: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(20)]
        );
    }

    proptest! {
        // A secret the neutral name leaves, a low-entropy one, tests nothing.
        #![proptest_config(ProptestConfig {
            cases: cases(),
            max_global_rejects: u32::MAX,
            failure_persistence: None::<Box<dyn FailurePersistence>>,
            ..ProptestConfig::default()
        })]
        #[test]
        fn a_name_masks_at_least_what_a_neutral_name_masks(
            kw in 0..KEYWORDS.len(),
            stop in 0..STOPS.len(),
            left in 0..LEFT.len(),
            shape in 0..5_usize,
            inner in 0..INNER.len(),
            sep in 0..SEPS.len(),
            seed in any::<u64>(),
        ) {
            let s = &*SCRUBBER;
            let (k, w) = (KEYWORDS[kw], STOPS[stop]);
            let path: Vec<String> = match shape {
                0 => vec![format!("{k}_{w}")],
                1 => vec![format!("{w}_{k}")],
                2 => vec![LEFT[left].to_owned()],
                3 => vec![k.to_owned(), w.to_owned()],
                _ => vec![k.to_owned()],
            };
            let path: Vec<&str> = path.iter().map(String::as_str).collect();
            let secret = hex(seed, 32);
            let value = format!("{}{}{secret}", INNER[inner], SEPS[sep]);
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let neutral = s.scrub_field_with(&["note"], value.as_bytes(), &mut scratch, &mut report);
            prop_assume!(!holds(neutral.as_deref(), &value, &secret));
            let named = s.scrub_field_with(&path, value.as_bytes(), &mut scratch, &mut report);
            prop_assert!(!holds(named.as_deref(), &value, &secret), "{:?} {}", path, value);
            let flag = format!("--{}", path.join("-"));
            let out = s.scrub_argument_with(Some(&flag), value.as_bytes(), &mut scratch, &mut report);
            prop_assert!(!holds(out.as_deref(), &value, &secret), "{} {}", flag, value);
        }

        #[test]
        fn a_second_scrub_changes_nothing(
            picks in proptest::collection::vec((0..FRAGMENTS.len(), 0..JOINS.len()), 1..7),
            seed in any::<u64>(),
        ) {
            let s = &*SCRUBBER;
            let mut text = String::new();
            for (i, &(f, j)) in picks.iter().enumerate() {
                text.push_str(&fragment(FRAGMENTS[f], seed.wrapping_add(u64::try_from(i).unwrap())));
                text.push_str(JOINS[j]);
            }
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let Some(once) = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report) else {
                return Ok(());
            };
            let twice = s.scrub_text_with(&once, &mut scratch, &mut report);
            prop_assert!(
                twice.is_none(),
                "{:?}\nonce  {:?}\ntwice {:?}",
                text,
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(&twice.unwrap_or_default()),
            );
        }

        /// The same pieces, each a value of its own under a key that names
        /// nothing.
        #[test]
        fn a_second_record_scrub_changes_nothing(
            picks in proptest::collection::vec(0..FRAGMENTS.len(), 1..7),
            seed in any::<u64>(),
        ) {
            let s = &*SCRUBBER;
            let record: serde_json::Map<String, serde_json::Value> = picks
                .iter()
                .enumerate()
                .map(|(i, &f)| {
                    let at = seed.wrapping_add(u64::try_from(i).unwrap());
                    (format!("f{i}"), serde_json::Value::String(fragment(FRAGMENTS[f], at)))
                })
                .collect();
            let raw = serde_json::to_vec(&record).unwrap();
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let Some(once) = s.scrub_json_with(&raw, &mut scratch, &mut report) else {
                return Ok(());
            };
            let twice = s.scrub_json_with(&once, &mut scratch, &mut report);
            prop_assert!(
                twice.is_none(),
                "{}\nonce  {}\ntwice {}",
                String::from_utf8_lossy(&raw),
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(&twice.unwrap_or_default()),
            );
        }
    }

    /// Pieces of a line, `#` a seeded secret, digest or Luhn-valid card.
    const FRAGMENTS: [&str; 20] = [
        "4111 1111 1111 1111",
        "4111111111111111",
        "5555555555554444",
        "card",
        "cc_num:",
        "[CREDIT_CARD_REDACTED]",
        "[card_REDACTED]",
        "[EMAIL_REDACTED]",
        "[AWS_ACCESS_TOKEN_REDACTED]",
        "bob@example.com",
        "chacha20-poly1305@openssh.com",
        "key_sha256=#64",
        "file_hash=#32",
        "ghp_#36",
        "token=#32",
        "IBAN GB82 WEST 1234 5698 7654 32",
        "1764116553123",
        "Fan speeds ( 3000 4111 1111 1111 1111 3000 )",
        "sender",
        "note",
    ];
    const JOINS: [&str; 5] = [" ", " and ", ", ", "\n", "  "];

    /// `piece` with its `#<n>` written as `n` seeded characters: hex after a
    /// key, letters and digits after `ghp_`.
    fn fragment(piece: &str, seed: u64) -> String {
        let Some((head, n)) = piece.split_once('#') else {
            return piece.to_owned();
        };
        let n: usize = n.parse().unwrap();
        let body = if head == "ghp_" {
            hex(seed, n)
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 3 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect()
        } else {
            hex(seed, n)
        };
        format!("{head}{body}")
    }
}
