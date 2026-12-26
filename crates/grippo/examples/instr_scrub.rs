// Project:   grippo
// File:      crates/grippo/examples/instr_scrub.rs
// Purpose:   The scrub hot path in instructions or time a call: clean and secret lines, text and fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Scrubber::bundled()` over the lines a log pipeline writes, one arm each:
//!
//! - `json200-clean`, `json1k-clean`: a JSON log line of about 200 B or 1 KB,
//!   nothing in it to mask, scrubbed in place in a reused buffer.
//! - `json200-secret`: a 200 B line whose message holds a token.
//! - `text-plain`: `scrub_text_with` on a plain log line of about 256 B.
//! - `text-pooled`: `scrub_text` on the same lines, its buffers from the rules' pool.
//! - `text-typographic`: `scrub_text_with` on each corpus line holding a
//!   curly quote or apostrophe, padded to about 256 B as `text-plain` is:
//!   the dialogue of three chapters of a typeset novel, and 7 lines of
//!   `naughty-strings` and `regex-testdata`.
//! - `text-typographic-raw`: the same lines as they are, prose paragraphs
//!   with their share of 0xE2 bytes.
//! - `text-many-tokens`: `scrub_text_with` on a line holding 32 tokens and
//!   3 KiB of plain text after them.
//! - `text-winpath`: `scrub_text_with` on the same line ending in a Windows path.
//! - `text-json-escaped`: `scrub_text_with` on a JSON log line of about 256 B whose
//!   message holds quoted words, so the text holds `\"`.
//! - `text-json-body`, `text-json-16k`: `scrub_text_with` on a JSON body of 20 items with a
//!   password after them, and on a list of 22 of those bodies.
//! - `text-json-line-4k`, `json-held-4k`: a list of 6 of those bodies after a plain log line's
//!   time and level, and as the message of a JSON log line, scrubbed as the `json*` arms are.
//! - `text-coloured`: `scrub_text_with` on a log line of about 256 B as a tracing
//!   subscriber writes it to a terminal, its time, level, target and field names in colour.
//! - `text-grep-colour`: `scrub_text_with` on a line as `grep --color=always -H`
//!   writes it, its file name, separator and match in colour.
//! - `text-url`, `text-url-user`, `text-url-password`: `scrub_text_with` on the
//!   same line ending in a URL with no userinfo, with a user alone, or with a
//!   password the URL masker replaces.
//! - `xml-event`: a Sysmon event of the corpus, scrubbed in place as W4's `scrub` row does, with
//!   the `xml` feature.
//! - `value-clean`, `value-secret`: a `serde_json::Value` of the 200 B JSON line, with or without
//!   a token, scrubbed in place, with the `scrub-json` feature.
//! - `value-clone`: the copy alone, which `value-secret` pays.
//! - `value-tail`: a copy of each of 64 records of a tailed file, under the policy hyperi-agent
//!   scrubs them with: the bundled and `net` rules, and the ids and hashes of a Windows event
//!   excepted.
//! - `value-windows`: the same over 9 real Sysmon events, each a `system` and an `event_data`
//!   object, so 7 of the 20 exceptions name a key. `value-windows-all` has no exceptions.
//! - `value-tail-clone`, `value-windows-clone`: the copy alone, which those arms pay.
//! - `fields-clean`: a `Fields` of six values, nothing to mask, scrubbed in place.
//! - `fields-secret`: a copy of a `Fields` with a token in `msg`, scrubbed in place.
//! - `fields-clone`: the copy alone, which `fields-secret` pays.
//! - `field-path`: `scrub_field_with` on a string leaf of the corpus's JSON
//!   records under its key path, 20,000 leaves in turn.
//! - `argument-path`: `scrub_argument_with` on those leaves, each after its
//!   last key as a `--` flag.
//! - `argument-words`: `scrub_argument_with` on each argument of the Sysmon
//!   command lines in the corpus, each after the argument before it, so bare
//!   and dashed words name what follows as they do on a real command line.
//! - `logfp-numbers`: `scrub_text_with` on the corpus lines that hold a bare
//!   number of 8 to 19 digits, the epochs, dates and ids a `LogFP` member reads.
//! - `text-keyword`, `text-keyword-dense`: `scrub_text_with` on lines holding
//!   bundled-rule keywords and no secret, one phrase a line or 256 bytes of them.
//! - `corpus-*`: texts of about 16 KiB of one kind of corpus record. `csv-mask`, `toml-mask` and `query-mask`
//!   go through `mask_text`, `csv-secrets` and `kv-secrets` through the field and secret layers,
//!   `access-au` through the PII checks with Australia's, `ini-find` through `find_with`, and
//!   `json-record` and `json-unread` through `scrub_json_with`, as one list and as a record a
//!   line, which fails closed.
//! - `net-{use,user,json,clean}-{command,regex047,regexmain,none}-{warm,cold}`:
//!   `scrub_text_with` with the opt-in `net use` and `net user` rules added, as
//!   the documented command rules, 0.4.7's regexes or main's `net use` regex,
//!   or the bundled rules alone, on lines ending in a `net use` or `net user`
//!   command, a JSON record holding both, or `net` commands holding no password.
//!
//! On a tree without the command rules, the `net-*-command-*` arms fail at setup.
//!
//! And the cold arms, each from the bundled rule config's text to one scrub of a 256 B line
//! that holds a token. The text is parsed, the rules built and the line scrubbed inside the
//! count, for every arm:
//!
//! - `cold-scrub`: `Scrubber::bundled()`, then `scrub_text_with`.
//! - `cold-scrub-hand`: the config read with the toml crate into the rules the regex crate
//!   runs (no path gate, a regex it parses as ASCII bytes), a `RegexSet` over their regexes
//!   and one more for a list of credential key names, then a `Regex` built for each pattern
//!   that fires and replacing what it finds. Both build ASCII with a size limit of 2 GiB, as
//!   the scrubber builds its rules.
//! - `cold-scrub-gated`: the same rules as gitleaks reads them, an aho-corasick scan of
//!   every rule's literals and then a `Regex` built for each rule whose literal is in
//!   the line.
//! - `cold-scrub-clean`, `cold-scrub-gated-clean`: the same on a line with no keyword.
//! - `cold-*-first`: the first call of a fresh process, a static's one-time init
//!   included: read it at `N` of 1.
//!
//! Setup holds the bytes each hand arm leaves to the scrubber's, and the scrubber's to the
//! hand set's on the line with a token and to the line itself on the clean one. The hand arms
//! leave out the entropy floor, the allowlists and the PII checks, so they do less than the
//! scrubber, and a rule that finds nothing allocates nothing in them as in the scrubber.
//!
//! Setup also holds what each other arm leaves of all its inputs, in order, to the digest
//! frozen in `ANSWERS`, so a changed answer of the same length stops the run.
//!
//! It builds against any tree that has `Scrubber::bundled`, so one file measures
//! `main` against a change to scrub. Run `instr_scrub json200-clean 200000` under
//! `perf stat -e instructions:u`, or `scripts/bench_optimised.py instr_scrub
//! --instructions`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/answers.rs"]
mod answers;
#[path = "common/cold.rs"]
mod cold;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::process::ExitCode;

use aho_corasick::AhoCorasick;
use answers::Answers;
use grippo::parse::{FieldSink, FieldValue, Fields, Hint};
#[cfg(feature = "xml")]
use grippo::scrub::XmlBytes;
use grippo::scrub::field::{CredentialMatcher, mask_text};
use grippo::scrub::{BUNDLED, JsonBytes, Layers, RuleConfig, RuleSpec, ScrubRules, Scrubber};
use grippo_testkit::corpus::Join;
use instr::{Arm, Iteration};
use regex::bytes::{NoExpand, Regex, RegexBuilder, RegexSetBuilder};
use serde::Deserialize;

/// A token the gitleaks rules mask, made at run time so the source holds nothing
/// a scanner would flag.
fn token() -> String {
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    format!("ghp_{run}")
}

/// The digest of what each arm leaves of its inputs. A `net` arm's warm and cold forms share
/// one figure.
const ANSWERS: &[(&str, u64)] = &[
    ("json200-clean", 0xb39b_db2e_d667_704e),
    ("json1k-clean", 0xf857_3fcf_9b45_8e94),
    ("json200-secret", 0x3dca_5b08_711e_cdf2),
    ("text-plain", 0x7b50_76ae_5856_1f6f),
    ("text-keyword", 0x57c5_83d9_12a3_569f),
    ("text-keyword-dense", 0x601e_0420_6c0c_c505),
    ("text-typographic", 0x2eab_fa5d_c99f_faee),
    ("text-pooled", 0x7b50_76ae_5856_1f6f),
    ("text-typographic-raw", 0xa94c_e2d2_64a4_61f2),
    ("logfp-numbers", 0x3892_bb4b_4572_2dc6),
    ("text-many-tokens", 0x19aa_86f7_5b91_c071),
    ("text-winpath", 0x3508_1c61_8d5e_71c9),
    ("text-json-escaped", 0xfd17_ba32_b660_1b57),
    ("text-json-body", 0xf84a_bdf3_2782_38e0),
    ("text-json-16k", 0x168d_9f73_4223_2986),
    ("text-json-line-4k", 0xeed9_89ff_6782_699d),
    ("json-held-4k", 0x1ff6_8e1d_f785_1a86),
    ("text-coloured", 0xd330_91f1_2dfc_e473),
    ("text-grep-colour", 0x1df8_d1b8_e897_7e6c),
    ("text-url", 0x2554_3e9b_d164_4eed),
    ("text-url-user", 0xda36_f40e_4397_6a35),
    ("text-url-password", 0x6ebc_9eb3_e27a_d94d),
    ("fields-clean", 0xb254_af43_d10d_f4dc),
    ("fields-secret", 0x076a_08a0_581e_3ecb),
    ("field-path", 0x3fa6_092d_7d03_672c),
    ("argument-words", 0x494f_763f_f766_c0e6),
    ("argument-path", 0x97c1_4d8b_9fb3_598d),
    ("xml-event", 0xa215_93f6_c2de_1c7a),
    ("value-clean", 0xb39b_db2e_d667_704e),
    ("value-secret", 0x3dca_5b08_711e_cdf2),
    ("value-tail", 0x9eff_0e38_8b5a_207c),
    ("value-windows", 0x0a3c_58fb_7232_74b6),
    ("value-windows-all", 0xeb8b_c054_a927_a948),
    ("corpus-csv-mask", 0x302b_c51a_2c05_ebb7),
    ("corpus-toml-mask", 0x41f4_881d_4adf_826a),
    ("corpus-query-mask", 0xedab_12c0_a2c9_4255),
    ("corpus-csv-secrets", 0x302b_c51a_2c05_ebb7),
    ("corpus-kv-secrets", 0x25a3_8033_c0bb_1424),
    ("corpus-access-au", 0x5bb0_c357_3df4_1216),
    ("corpus-ini-find", 0xb9b2_3f3a_46fd_0825),
    ("corpus-json-record", 0xf844_5609_32e0_5111),
    ("corpus-json-unread", 0x0243_9a15_b246_49ed),
    ("net-use-command", 0x67d0_3e7e_bbc8_32b8),
    ("net-user-command", 0xf660_6977_c4b3_76e5),
    ("net-json-command", 0xfaf5_13a5_b10e_53b5),
    ("net-clean-command", 0xf80f_4bae_8552_921d),
    ("net-use-regex047", 0x67d0_3e7e_bbc8_32b8),
    ("net-user-regex047", 0xf660_6977_c4b3_76e5),
    ("net-json-regex047", 0xfaf5_13a5_b10e_53b5),
    ("net-clean-regex047", 0xf80f_4bae_8552_921d),
    ("net-use-regexmain", 0x67d0_3e7e_bbc8_32b8),
    ("net-user-regexmain", 0xf660_6977_c4b3_76e5),
    ("net-json-regexmain", 0xfaf5_13a5_b10e_53b5),
    ("net-clean-regexmain", 0xf80f_4bae_8552_921d),
    ("net-use-none", 0x3559_b959_c916_fde6),
    ("net-user-none", 0xae26_913a_608a_fc10),
    ("net-json-none", 0xfaa5_839d_a3f2_e1f9),
    ("net-clean-none", 0xf80f_4bae_8552_921d),
];

/// Holds what `left` gives for each of `inputs` to the figure frozen for `name`.
fn hold<T>(name: &str, inputs: impl IntoIterator<Item = T>, mut left: impl FnMut(T) -> Vec<u8>) {
    let mut answers = Answers::default();
    for input in inputs {
        answers.add(&left(input));
    }
    let want = ANSWERS.iter().find(|(arm, _)| *arm == name);
    answers.held(name, want.map_or(0, |&(_, figure)| figure));
}

/// The text arms whose lines each hold a secret.
const MASKED: &[&str] = &[
    "text-many-tokens",
    "text-json-body",
    "text-json-16k",
    "text-json-line-4k",
    "text-url-password",
    "net-use-command",
    "net-json-command",
];

/// Holds what `scrub_text_with` leaves of each of `lines` under `scrubber`, which the arm
/// doesn't share, so its first iterations find their own as cold as before.
fn hold_text(name: &str, scrubber: &Scrubber, lines: &[String]) {
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    hold(name, lines, |line| {
        report.clear();
        let text = line.as_bytes();
        let left = scrubber.scrub_text_with(text, &mut scratch, &mut report);
        assert!(
            left.is_some() || !MASKED.contains(&name),
            "{name} masks nothing in {line}"
        );
        left.unwrap_or_else(|| text.to_vec())
    });
}

/// Holds what the pooled `scrub_text` leaves of each of `lines`.
fn hold_pooled(lines: &[String]) {
    let scrubber = Scrubber::bundled().unwrap();
    hold("text-pooled", lines, |line| {
        let text = line.as_bytes();
        scrubber.scrub_text(text).unwrap_or_else(|| text.to_vec())
    });
}

/// Holds what `scrub_field_with` leaves of each value of `pairs` under its path of `paths`.
fn hold_paths(paths: &[Vec<&str>], pairs: &[(Vec<String>, Vec<u8>)]) {
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    hold(
        "field-path",
        paths.iter().zip(pairs),
        |(path, (_, value))| {
            report.clear();
            scrubber
                .scrub_field_with(path, value, &mut scratch, &mut report)
                .unwrap_or_else(|| value.clone())
        },
    );
}

/// Holds the fields `record` has once scrubbed, names and values in order.
fn hold_fields(name: &str, mut record: Fields<'static>) {
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    scrubber.scrub_in_place_with(&mut record, &mut scratch, &mut report);
    hold(name, record.iter(), |(field, value)| {
        [field.as_bytes(), b"=", &value.bytes].concat()
    });
}

/// Holds what `scrub_argument_with` leaves of each `(flag, value)` of `pairs`.
fn hold_arguments(name: &str, pairs: &[(String, Vec<u8>)]) {
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    hold(name, pairs, |(flag, value)| {
        report.clear();
        scrubber
            .scrub_argument_with(Some(flag), value, &mut scratch, &mut report)
            .unwrap_or_else(|| value.clone())
    });
}

/// A log line of about 256 bytes ending in `tail`.
fn line(n: usize, tail: &str) -> String {
    let mut text = format!(
        "2026-11-28T11:{:02}:{:02}.123Z INFO web{:02} request served path=/v1/items/{n} status=200 bytes={} ",
        n % 60,
        (n * 7) % 60,
        n % 9,
        n * 37
    );
    while text.len() + tail.len() < 256 {
        text.push_str("upstream ok cache hit retry none ");
    }
    text.push_str(tail);
    text
}

/// A JSON body of 20 items with a password after them, a space after each `:` and `,`.
fn json_body() -> String {
    let items: Vec<String> = (0..20)
        .map(|n| format!(r#"{{"sku": "s{n}", "qty": {n}}}"#))
        .collect();
    format!(
        r#"{{"id": 81234, "user": {{"name": "ann", "email": "ann@example.com"}}, "items": [{}], "password": "hunter2-long-enough"}}"#,
        items.join(", ")
    )
}

/// A JSON list of `n` [`json_body`]s.
fn json_list(n: usize) -> String {
    format!("[{}]", vec![json_body(); n].join(","))
}

/// A log line of about 256 bytes as tracing-subscriber's ANSI format writes it.
fn coloured_line(n: usize) -> String {
    let field = |key: &str, value: String| format!("\x1b[3m{key}\x1b[0m\x1b[2m=\x1b[0m{value} ");
    let mut text = format!(
        "\x1b[2m2026-11-28T11:{:02}:{:02}.123456Z\x1b[0m \x1b[32m INFO\x1b[0m \
         \x1b[2mweb{:02}::serve\x1b[0m\x1b[2m:\x1b[0m request served {}{}{}",
        n % 60,
        (n * 7) % 60,
        n % 9,
        field("path", format!("/v1/items/{n}")),
        field("status", "200".to_owned()),
        field("bytes", (n * 37).to_string()),
    );
    while text.len() < 256 {
        text.push_str("upstream ok cache hit retry none ");
    }
    text
}

/// A log line as `grep --color=always -H status` writes it.
fn grep_line(n: usize) -> String {
    let hit = line(n, "").replacen("status", "\x1b[01;31m\x1b[Kstatus\x1b[m\x1b[K", 1);
    format!(
        "\x1b[35m\x1b[K/var/log/web{:02}.log\x1b[m\x1b[K\x1b[36m\x1b[K:\x1b[m\x1b[K{hit}",
        n % 9
    )
}

/// 300 log lines, each ending in the URL text `tail` makes.
fn url_lines(tail: fn(usize) -> String) -> Vec<String> {
    (0..300).map(|n| line(n, &tail(n))).collect()
}

/// The corpus source of typeset prose.
const PROSE: &str = "standardebooks-pride-and-prejudice";

/// What a `corpus-*` arm calls on each of its texts, and the bytes it answers.
type Call = Box<dyn FnMut(&[u8]) -> Vec<u8>>;

/// A scrubber of the bundled rules running `layers`, with the checks of `regions` beside them.
fn layered(layers: Layers, regions: &[&str]) -> Scrubber {
    let rules = ScrubRules::builder().layers(layers);
    let rules = rules.regions(regions.iter().copied());
    let rules = rules.build(&RuleConfig::bundled().unwrap()).unwrap();
    rules.policy().build().unwrap()
}

/// `scrub_text_with` under `scrubber`.
fn text_call(scrubber: Scrubber) -> Call {
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    Box::new(move |text| {
        report.clear();
        let left = scrubber.scrub_text_with(text, &mut scratch, &mut report);
        left.unwrap_or_else(|| text.to_vec())
    })
}

/// `mask_text` with the default terms.
fn mask_call() -> Call {
    let terms = CredentialMatcher::default_terms();
    Box::new(|text| {
        let text = std::str::from_utf8(text).unwrap();
        mask_text(text, terms, "[MASK]").into_owned().into_bytes()
    })
}

/// `find_with`, each find's rule and place.
fn find_call() -> Call {
    let scrubber = Scrubber::bundled().unwrap();
    let mut scratch = scrubber.scratch();
    Box::new(move |text| {
        let found = scrubber.find_with(text, &mut scratch);
        let found = found.iter().map(|f| format!("{} {:?}\n", f.rule, f.secret));
        found.collect::<String>().into_bytes()
    })
}

/// `scrub_json_with` under the bundled rules.
fn json_call() -> Call {
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    Box::new(move |json| {
        report.clear();
        let left = scrubber.scrub_json_with(json, &mut scratch, &mut report);
        left.unwrap_or_else(|| json.to_vec())
    })
}

/// Eight texts of about 16 KiB, each of `tag`'s records in turn, joined by `join`.
fn corpus_texts(tag: &str, join: Join<'_>) -> Vec<Vec<u8>> {
    let mut records = (grippo_testkit::corpus::mixed(tag, None).iter())
        .filter(|record| record.len() <= 16 * 1024 && std::str::from_utf8(record).is_ok())
        .cycle();
    let text = |_| {
        let mut text = join.open.to_vec();
        while text.len() < 16 * 1024 {
            let sep = if text.len() > join.open.len() {
                join.sep
            } else {
                b""
            };
            text.extend_from_slice(sep);
            text.extend_from_slice(records.next().expect("the corpus holds one"));
        }
        text.extend_from_slice(join.close);
        text
    };
    (0..8).map(text).collect()
}

/// An arm of what `call` makes over [`corpus_texts`] in turn.
fn corpus_arm(
    name: &'static str,
    tag: &'static str,
    join: Join<'static>,
    call: fn() -> Call,
) -> Arm {
    Arm::new(name, move || {
        let texts = corpus_texts(tag, join);
        let mut first = call();
        hold(name, &texts, |text| first(text));
        let mut call = call();
        Box::new(move |i: usize| call(&texts[i % texts.len()]).len() as u64)
    })
}

/// The kinds of record whose texts cost each layer its own way.
fn corpus_arms() -> [Arm; 9] {
    const LINES: Join<'_> = Join::LINES;
    let secrets = || text_call(layered(Layers::FIELD.with(Layers::SECRET), &[]));
    let au = || text_call(layered(Layers::PII, &["au"]));
    [
        corpus_arm("corpus-csv-mask", "csv", LINES, mask_call),
        corpus_arm("corpus-toml-mask", "toml-valid", LINES, mask_call),
        corpus_arm("corpus-query-mask", "query-strings", LINES, mask_call),
        corpus_arm("corpus-csv-secrets", "csv", LINES, secrets),
        corpus_arm("corpus-kv-secrets", "kv", LINES, secrets),
        corpus_arm("corpus-access-au", "access", LINES, au),
        corpus_arm("corpus-ini-find", "ini", LINES, find_call),
        corpus_arm("corpus-json-record", "ndjson", Join::ARRAY, json_call),
        corpus_arm("corpus-json-unread", "ndjson", LINES, json_call),
    ]
}

/// Each corpus line holding a curly quote or apostrophe.
fn typographic_lines() -> Vec<String> {
    let mut out = Vec::new();
    for (id, path) in [
        ("naughty-strings", "blns.txt"),
        ("regex-testdata", "testdata/regression.toml"),
        (PROSE, "src/epub/text/chapter-1.xhtml"),
        (PROSE, "src/epub/text/chapter-2.xhtml"),
        (PROSE, "src/epub/text/chapter-3.xhtml"),
    ] {
        let bytes = grippo_testkit::corpus::file_bytes(id, path);
        for (_, line) in grippo_testkit::corpus::lines(&bytes) {
            let line = String::from_utf8_lossy(line);
            if line.contains(['\u{201c}', '\u{201d}', '\u{2018}', '\u{2019}']) {
                out.push(line.into_owned());
            }
        }
    }
    assert!(!out.is_empty(), "the corpus has no curly-quoted line");
    out
}

/// A `scrub_text_with` arm over `lines` in turn.
fn text_arm(name: &'static str, lines: fn() -> Vec<String>) -> Arm {
    Arm::new(name, move || {
        let lines = lines();
        hold_text(name, &Scrubber::bundled().unwrap(), &lines);
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        Box::new(move |i: usize| {
            report.clear();
            let text = lines[i % lines.len()].as_bytes();
            scrubber
                .scrub_text_with(text, &mut scratch, &mut report)
                .map_or(0, |v| v.len() as u64)
        })
    })
}

/// Whether `line` holds a bare run of 8 to 19 digits: set apart from its
/// neighbours by a blank, a quote, a bracket or a separator, as a `LogFP` member is.
fn has_number(line: &[u8]) -> bool {
    const APART: &[u8] = b"\"'`\\=:,;()[]{}<>|";
    let apart = |b: Option<&u8>| b.is_none_or(|b| b.is_ascii_whitespace() || APART.contains(b));
    let mut at = 0;
    while at < line.len() {
        if !line[at].is_ascii_digit() {
            at += 1;
            continue;
        }
        let len = line[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        let before = at.checked_sub(1).map(|i| &line[i]);
        if (8..=19).contains(&len) && apart(before) && apart(line.get(at + len)) {
            return true;
        }
        at += len;
    }
    false
}

/// Each line of the corpus's text, key=value and JSON logs that holds a bare number of 8 to
/// 19 digits, up to a kilobyte of it.
fn number_lines() -> Vec<String> {
    let mut out = Vec::new();
    grippo_testkit::corpus::for_each_record_of(
        &["text", "cef", "syslog", "kv", "logfmt", "access", "json"],
        |r| {
            if r.unit == grippo_testkit::corpus::Unit::Line
                && r.bytes.len() <= 1024
                && has_number(r.bytes)
                && let Ok(line) = std::str::from_utf8(r.bytes)
            {
                out.push(line.to_owned());
            }
        },
    );
    assert!(!out.is_empty(), "the corpus has no line with a bare number");
    out
}

/// A JSON log line about `size` bytes long, its message ending in `tail`.
fn json_line(size: usize, tail: &str) -> Vec<u8> {
    let mut message = String::from("flushed batch to the sink ");
    let mut fields = serde_json::json!({
        "ts": "2026-12-01T10:00:00.123Z",
        "level": "INFO",
        "target": "dfe_receiver::sink",
        "rows": 4096,
        "bytes": 1_048_576,
    });
    let mut n = 0;
    loop {
        let mut out = fields.clone();
        out["msg"] = format!("{message}{tail}").into();
        let bytes = serde_json::to_vec(&out).unwrap();
        if bytes.len() >= size {
            return bytes;
        }
        if size > 512 && n % 4 == 0 {
            fields[format!("attr_{n}")] = format!("value {n} ok").into();
        } else {
            message.push_str("ok ");
        }
        n += 1;
    }
}

/// Each string leaf of the corpus's JSON records with its key path, at most
/// `most`, for the `field-path` and `argument-path` arms.
fn corpus_pairs(most: usize) -> Vec<(Vec<String>, Vec<u8>)> {
    fn leaves(
        value: &serde_json::Value,
        path: &mut Vec<String>,
        out: &mut Vec<(Vec<String>, Vec<u8>)>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, inner) in map {
                    path.push(key.clone());
                    leaves(inner, path, out);
                    path.pop();
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| leaves(v, path, out)),
            serde_json::Value::String(s) if !path.is_empty() => {
                out.push((path.clone(), s.as_bytes().to_vec()));
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    grippo_testkit::corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if out.len() < most
            && let Ok(value) = serde_json::from_slice::<serde_json::Value>(r.bytes)
        {
            leaves(&value, &mut Vec::new(), &mut out);
        }
    });
    out.truncate(most);
    assert!(!out.is_empty(), "the corpus has no JSON record");
    out
}

/// Each argument of the corpus's Sysmon command lines with the one before it,
/// split at white space.
fn command_pairs() -> Vec<(String, Vec<u8>)> {
    const OPEN: &str = "<Data Name='CommandLine'>";
    let mut out = Vec::new();
    for path in [
        "datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log",
        "datasets/attack_techniques/T1057/process_commandline_discovery/wmic-cmdline-sysmon.log",
        "datasets/attack_techniques/T1059.001/soaphound/sysmon_soaphound.log",
        "datasets/attack_techniques/T1078/defaultaccount/windows-sysmon.log",
    ] {
        let bytes = grippo_testkit::corpus::file_bytes("attack-data", path);
        let text = String::from_utf8_lossy(&bytes);
        for rest in text.split(OPEN).skip(1) {
            let Some((line, _)) = rest.split_once("</Data>") else {
                continue;
            };
            let words: Vec<&str> = line.split_whitespace().collect();
            for pair in words.windows(2) {
                out.push((pair[0].to_owned(), pair[1].as_bytes().to_vec()));
            }
        }
    }
    assert!(!out.is_empty(), "the corpus has no Sysmon command line");
    out
}

/// The opt-in `net use` and `net user` rules an arm adds to the bundled set.
#[derive(Clone, Copy)]
enum Net {
    /// The command rules `docs/scrub.md` documents.
    Command,
    /// The regexes 0.4.7 shipped.
    Regex047,
    /// The `net use` regex of `net_use_regex_main.txt`, with 0.4.7's `net user` regex.
    RegexMain,
    /// The bundled rules alone.
    None,
}

/// A `[[rules]]` block reading `regex` under `id`.
fn regex_rule(id: &str, regex: &str) -> String {
    format!("[[rules]]\nid = \"{id}\"\nregex = '''{regex}'''\nkeywords = [\"net\"]\n")
}

/// The bundled config with the opt-in `net use` and `net user` rules.
fn net_config() -> RuleConfig {
    let mut config = RuleConfig::bundled().unwrap();
    config.rules.extend(
        ["windows-net-use-password", "windows-net-user-password"]
            .map(|id| RuleSpec::opt_in(id).unwrap()),
    );
    config
}

/// A file of the scrub fixtures.
fn fixture(name: &str) -> String {
    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/scrub/");
    std::fs::read_to_string(format!("{FIXTURES}{name}")).unwrap()
}

/// The bundled rules and the `net` rules of `net`.
fn net_scrubber(net: Net) -> Scrubber {
    let user_rule = regex_rule(
        "windows-net-user-password",
        &fixture("net_user_regex_0_4_7.txt"),
    );
    let toml = match net {
        Net::None => return Scrubber::bundled().unwrap(),
        Net::Command => return Scrubber::new(&net_config()).unwrap(),
        Net::Regex047 => {
            regex_rule(
                "windows-net-use-password",
                &fixture("net_use_regex_0_4_7.txt"),
            ) + "\n"
                + &user_rule
        }
        Net::RegexMain => {
            regex_rule(
                "windows-net-use-password",
                &fixture("net_use_regex_main.txt"),
            ) + "\n"
                + &user_rule
        }
    };
    let mut config = RuleConfig::bundled().unwrap();
    let added = RuleConfig::from_toml(&toml).unwrap().rules;
    assert_eq!(added.len(), 2, "two net rules");
    config.rules.extend(added);
    Scrubber::new(&config).unwrap()
}

/// A password made at run time, so the source holds nothing a scanner flags.
fn password(n: usize) -> String {
    let shift = u8::try_from(n % 26).unwrap();
    let run: String = (0..10_u8)
        .map(|i| char::from(b'a' + (i * 5 + shift) % 26))
        .collect();
    format!("{run}{n}!")
}

/// 300 log lines, each ending in the command `command` makes.
fn net_lines(command: fn(usize, &str) -> String) -> Vec<String> {
    (0..300)
        .map(|n| line(n, &command(n, &password(n))))
        .collect()
}

/// The lines of a `net-*` arm.
fn net_kind(kind: &str) -> Vec<String> {
    match kind {
        "use" => net_lines(|n, pw| match n % 3 {
            0 => format!(r"net use \\files{n}\share {pw} /user:corp\svc{n}"),
            1 => format!(r"net use z: \\files{n}\share /user:corp\svc{n} {pw} /persistent:no"),
            _ => format!(r#"cmd /c net use \\files{n}\ipc$ "{pw}" /u:svc{n} & echo ok"#),
        }),
        "user" => net_lines(|n, pw| match n % 3 {
            0 => format!("net user svc{n} {pw} /add"),
            1 => format!(r#"net1 user /domain svc{n} "{pw}""#),
            _ => format!("net user svc{n} * /active:yes"),
        }),
        "json" => (0..300)
            .map(|n| {
                let pw = password(n);
                let command = format!(
                    "cmd.exe /c \"net use \\\\files{n}\\share {pw} /user:svc{n}\"\r\nnet user svc{n} {pw}"
                );
                serde_json::json!({"EventID": 1, "Image": "cmd.exe", "CommandLine": command})
                    .to_string()
            })
            .collect(),
        _ => net_lines(|n, _| format!(r"net view \\files{n} & net time /domain & dotnet run")),
    }
}

/// A `scrub_text_with` arm over `kind`'s lines under `net`'s rules. A warm
/// arm reuses its scratch, a cold one takes a fresh scratch each line, so a
/// regex's lazy DFA starts empty.
fn net_arm(name: String, net: Net, kind: &'static str, warm: bool) -> Arm {
    Arm::new(name.clone(), move || {
        let lines = net_kind(kind);
        let scrubber = net_scrubber(net);
        let masked = lines
            .iter()
            .filter(|l| scrubber.scrub_text(l.as_bytes()).is_some())
            .count();
        assert!(
            matches!(net, Net::None) || (masked == 0) == (kind == "clean"),
            "{kind}: {masked} lines masked"
        );
        let shared = name.trim_end_matches("-warm").trim_end_matches("-cold");
        hold_text(shared, &net_scrubber(net), &lines);
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        Box::new(move |i: usize| {
            report.clear();
            if !warm {
                scratch = scrubber.scratch();
            }
            let text = lines[i % lines.len()].as_bytes();
            scrubber
                .scrub_text_with(text, &mut scratch, &mut report)
                .map_or(0, |v| v.len() as u64)
        })
    })
}

/// Each `net-*` arm: every line kind under each rule set, warm and cold.
fn net_arms() -> Vec<Arm> {
    let mut out = Vec::new();
    for (net, rules) in [
        (Net::Command, "command"),
        (Net::Regex047, "regex047"),
        (Net::RegexMain, "regexmain"),
        (Net::None, "none"),
    ] {
        for kind in ["use", "user", "json", "clean"] {
            for warm in [true, false] {
                let heat = if warm { "warm" } else { "cold" };
                out.push(net_arm(
                    format!("net-{kind}-{rules}-{heat}"),
                    net,
                    kind,
                    warm,
                ));
            }
        }
    }
    out
}

/// The record `fields-*` scrub, its message ending in `tail`.
fn fields(tail: &str) -> Fields<'static> {
    let mut out = Fields::new();
    for (name, value, hint) in [
        ("ts", "2026-12-01T10:00:00.123Z", Hint::Timestamp),
        ("level", "INFO", Hint::Text),
        ("target", "dfe_receiver::sink", Hint::Text),
        ("rows", "4096", Hint::Int),
        ("bytes", "1048576", Hint::Int),
    ] {
        out.field(name, FieldValue::borrowed(value.as_bytes(), hint));
    }
    let message = format!("flushed batch to the sink ok ok ok {tail}");
    out.field("msg", FieldValue::owned(message.into_bytes(), Hint::Text));
    out
}

fn json_arm(name: &'static str, line: fn() -> Vec<u8>) -> Arm {
    Arm::new(name, move || {
        let source = line();
        {
            let checker = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (checker.scratch(), checker.report());
            hold(name, [&source], |line| {
                let mut buffer = JsonBytes(line.clone());
                checker.scrub_in_place_with(&mut buffer, &mut scratch, &mut report);
                buffer.0
            });
        }
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut buffer = JsonBytes(Vec::with_capacity(2 * source.len()));
        let iteration: Iteration = Box::new(move |_: usize| {
            report.clear();
            buffer.0.clear();
            buffer.0.extend_from_slice(&source);
            let changed = scrubber.scrub_in_place_with(&mut buffer, &mut scratch, &mut report);
            buffer.0.len() as u64 + u64::from(changed)
        });
        iteration
    })
}

#[allow(clippy::too_many_lines, reason = "one table of arms")]
fn arms() -> Vec<Arm> {
    let mut out = vec![
        json_arm("json200-clean", || json_line(200, "")),
        json_arm("json1k-clean", || json_line(1024, "")),
        json_arm("json200-secret", || json_line(200, &token())),
        json_arm("json-held-4k", || {
            let line = serde_json::json!({"level": "INFO", "message": json_list(6)});
            serde_json::to_vec(&line).unwrap()
        }),
        text_arm("text-plain", || (0..300).map(|n| line(n, "")).collect()),
        text_arm("text-keyword", || {
            (0..300)
                .map(|n| line(n, "auth refreshed for key id 42, access granted to the api"))
                .collect()
        }),
        text_arm("text-keyword-dense", || {
            (0..300)
                .map(|n| {
                    let mut text = format!("{n} ");
                    while text.len() < 256 {
                        text.push_str("key=1 token=2 api=3 auth=4 secret=5 access=6 ");
                    }
                    text
                })
                .collect()
        }),
        text_arm("text-typographic", || {
            let lines = typographic_lines();
            (0..300).map(|n| line(n, &lines[n % lines.len()])).collect()
        }),
        Arm::new("text-pooled", || {
            let lines: Vec<String> = (0..300).map(|n| line(n, "")).collect();
            hold_pooled(&lines);
            let scrubber = Scrubber::bundled().unwrap();
            Box::new(move |i: usize| {
                let text = lines[i % lines.len()].as_bytes();
                scrubber.scrub_text(text).map_or(0, |v| v.len() as u64)
            })
        }),
        text_arm("text-typographic-raw", typographic_lines),
        text_arm("logfp-numbers", number_lines),
        text_arm("text-many-tokens", || {
            let tail = format!(
                "{} {}",
                vec![token(); 32].join(" "),
                "upstream ok ".repeat(256)
            );
            (0..300).map(|n| line(n, &tail)).collect()
        }),
        text_arm("text-winpath", || {
            url_lines(|n| format!(r"opened C:\Users\svc{n}\AppData\Local\app\cache.db"))
        }),
        text_arm("text-json-escaped", || {
            (0..300)
                .map(|n| {
                    let tail =
                        format!(r#"user {n} said "account" and "client" config record header"#);
                    String::from_utf8(json_line(256, &tail)).unwrap()
                })
                .collect()
        }),
        text_arm("text-json-body", || vec![json_body()]),
        text_arm("text-json-16k", || vec![json_list(22)]),
        text_arm("text-json-line-4k", || {
            let time = "2026-12-01T10:00:00.123Z";
            vec![format!(
                "{time} INFO dfe_receiver::sink: body {}",
                json_list(6)
            )]
        }),
        text_arm("text-coloured", || (0..300).map(coloured_line).collect()),
        text_arm("text-grep-colour", || (0..300).map(grep_line).collect()),
        text_arm("text-url", || {
            url_lines(|n| format!("get https://cdn.example.net/v1/{n}?sig=a1b2"))
        }),
        text_arm("text-url-user", || {
            url_lines(|n| format!("clone ssh://git@code{n}.example.net/repo.git"))
        }),
        text_arm("text-url-password", || {
            url_lines(|n| format!("connect postgres://svc:hunter{n}@db.example.net/app"))
        }),
        Arm::new("fields-clean", || {
            hold_fields("fields-clean", fields(""));
            let mut record = fields("");
            let scrubber = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            Box::new(move |_: usize| {
                report.clear();
                let changed = scrubber.scrub_in_place_with(&mut record, &mut scratch, &mut report);
                record.len() as u64 + u64::from(changed)
            })
        }),
        Arm::new("fields-secret", || {
            let template = fields(&token());
            hold_fields("fields-secret", template.clone());
            let scrubber = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            Box::new(move |_: usize| {
                report.clear();
                let mut record = template.clone();
                let changed = scrubber.scrub_in_place_with(&mut record, &mut scratch, &mut report);
                record.len() as u64 + u64::from(changed)
            })
        }),
        Arm::new("fields-clone", || {
            let template = fields(&token());
            Box::new(move |_: usize| template.clone().len() as u64)
        }),
        Arm::new("field-path", || {
            let pairs: &'static [(Vec<String>, Vec<u8>)] = corpus_pairs(20_000).leak();
            // Each path as `&str` keys, built in setup so the count holds no allocation of the bench's.
            let paths: Vec<Vec<&str>> = pairs
                .iter()
                .map(|(path, _)| path.iter().map(String::as_str).collect())
                .collect();
            hold_paths(&paths, pairs);
            let scrubber = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            Box::new(move |i: usize| {
                report.clear();
                let at = i % pairs.len();
                let (path, value) = (&paths[at], &pairs[at].1);
                scrubber
                    .scrub_field_with(path, value, &mut scratch, &mut report)
                    .map_or(0, |v| v.len() as u64)
            })
        }),
        Arm::new("argument-words", || {
            let pairs = command_pairs();
            hold_arguments("argument-words", &pairs);
            let scrubber = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            Box::new(move |i: usize| {
                report.clear();
                let (flag, value) = &pairs[i % pairs.len()];
                scrubber
                    .scrub_argument_with(Some(flag), value, &mut scratch, &mut report)
                    .map_or(0, |v| v.len() as u64)
            })
        }),
        Arm::new("argument-path", || {
            let pairs: Vec<(String, Vec<u8>)> = corpus_pairs(20_000)
                .into_iter()
                .map(|(path, value)| (format!("--{}", path.last().unwrap()), value))
                .collect();
            hold_arguments("argument-path", &pairs);
            let scrubber = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
            Box::new(move |i: usize| {
                report.clear();
                let (flag, value) = &pairs[i % pairs.len()];
                scrubber
                    .scrub_argument_with(Some(flag), value, &mut scratch, &mut report)
                    .map_or(0, |v| v.len() as u64)
            })
        }),
    ];
    #[cfg(feature = "xml")]
    out.push(xml_arm());
    #[cfg(feature = "scrub-json")]
    out.extend([
        value_arm("value-clean", false),
        value_arm("value-secret", true),
        value_clone_arm(),
        agent_arm("value-tail", "tail_events.jsonl", &AGENT_EXCEPTIONS),
        copy_arm("value-tail-clone", "tail_events.jsonl"),
        agent_arm("value-windows", "windows_events.jsonl", &AGENT_EXCEPTIONS),
        agent_arm("value-windows-all", "windows_events.jsonl", &[]),
        copy_arm("value-windows-clone", "windows_events.jsonl"),
    ]);
    out.extend(corpus_arms());
    out.extend(net_arms());
    out
}

/// The corpus's Sysmon events scrubbed in place, as W4's `scrub` arm does.
#[cfg(feature = "xml")]
fn xml_arm() -> Arm {
    Arm::new("xml-event", || {
        let mut events: Vec<Vec<u8>> = Vec::new();
        grippo_testkit::corpus::for_each_record("xml-lines", |r| {
            if r.bytes.starts_with(b"<Event") {
                events.push(r.bytes.to_vec());
            }
        });
        assert!(!events.is_empty(), "the corpus has no Sysmon event");
        let checker = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (checker.scratch(), checker.report());
        hold("xml-event", &events, |event| {
            report.clear();
            let mut buffer = XmlBytes(event.clone());
            checker.scrub_in_place_with(&mut buffer, &mut scratch, &mut report);
            buffer.0
        });
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut buffer = XmlBytes(Vec::with_capacity(4096));
        Box::new(move |i: usize| {
            report.clear();
            buffer.0.clear();
            buffer.0.extend_from_slice(&events[i % events.len()]);
            let changed = scrubber.scrub_in_place_with(&mut buffer, &mut scratch, &mut report);
            buffer.0.len() as u64 + u64::from(changed)
        })
    })
}

/// A `serde_json::Value` of a 200 B JSON line scrubbed in place, a fresh copy
/// each time when it holds a token to mask.
#[cfg(feature = "scrub-json")]
fn value_arm(name: &'static str, secret: bool) -> Arm {
    Arm::new(name, move || {
        let tail = if secret { token() } else { String::new() };
        let template: serde_json::Value = serde_json::from_slice(&json_line(200, &tail)).unwrap();
        {
            let checker = Scrubber::bundled().unwrap();
            let (mut scratch, mut report) = (checker.scratch(), checker.report());
            hold(name, [template.clone()], |mut record| {
                checker.scrub_value_with(&mut record, &mut scratch, &mut report);
                serde_json::to_vec(&record).unwrap()
            });
        }
        let scrubber = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        let mut record = template.clone();
        Box::new(move |_: usize| {
            report.clear();
            if secret {
                record = template.clone();
            }
            u64::from(scrubber.scrub_value_with(&mut record, &mut scratch, &mut report))
        })
    })
}

/// The copy of the `value-secret` record alone.
#[cfg(feature = "scrub-json")]
fn value_clone_arm() -> Arm {
    Arm::new("value-clone", || {
        let template: serde_json::Value =
            serde_json::from_slice(&json_line(200, &token())).unwrap();
        Box::new(move |_: usize| {
            template
                .clone()
                .as_object()
                .map_or(0, |fields| fields.len() as u64)
        })
    })
}

/// The fields hyperi-agent leaves unscrubbed: the ids and hashes of a Windows event.
#[cfg(feature = "scrub-json")]
const AGENT_EXCEPTIONS: [&str; 20] = [
    "system.user_id",
    "system.provider_guid",
    "system.activity_id",
    "system.related_activity_id",
    "event_data.SubjectUserSid",
    "event_data.TargetUserSid",
    "event_data.SubjectLogonId",
    "event_data.TargetLogonId",
    "event_data.TargetLinkedLogonId",
    "event_data.LogonId",
    "event_data.LogonGuid",
    "event_data.TargetLogonGuid",
    "event_data.ProcessGuid",
    "event_data.ParentProcessGuid",
    "event_data.SourceProcessGuid",
    "event_data.TargetProcessGuid",
    "event_data.SourceProcessGUID",
    "event_data.TargetProcessGUID",
    "event_data.Hashes",
    "event_data.Hash",
];

/// The records of a fixture, one a line.
#[cfg(feature = "scrub-json")]
fn records(file: &str) -> Vec<serde_json::Value> {
    let lines = fixture(file);
    let records = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap());
    records.collect()
}

/// Each record of `file` scrubbed in place as hyperi-agent does, a fresh copy each time, with
/// `except` left alone.
#[cfg(feature = "scrub-json")]
fn agent_arm(name: &'static str, file: &'static str, except: &'static [&str]) -> Arm {
    Arm::new(name, move || {
        let events = records(file);
        let rules = grippo::scrub::ScrubRules::builder().build(&net_config());
        let policy = rules.unwrap().policy();
        let scrubber = policy
            .except_fields(except.iter().copied())
            .build()
            .unwrap();
        let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
        // The events hold no secret, so a planted one shows what the exceptions leave.
        let mut planted = serde_json::json!({"event_data": {"Hash": token(), "Image": token()}});
        scrubber.scrub_in_place_with(&mut planted, &mut scratch, &mut report);
        let left = ["Hash", "Image"].map(|key| planted["event_data"][key] == token());
        assert_eq!(left, [!except.is_empty(), false], "{name}");
        hold(name, &events, |event| {
            let mut event = event.clone();
            scrubber.scrub_in_place_with(&mut event, &mut scratch, &mut report);
            serde_json::to_vec(&event).unwrap()
        });
        Box::new(move |i: usize| {
            let mut event = events[i % events.len()].clone();
            u64::from(scrubber.scrub_in_place_with(&mut event, &mut scratch, &mut report))
        })
    })
}

/// The copy of a record of `file` alone.
#[cfg(feature = "scrub-json")]
fn copy_arm(name: &'static str, file: &'static str) -> Arm {
    Arm::new(name, move || {
        let events = records(file);
        Box::new(move |i: usize| {
            let event = events[i % events.len()].clone();
            event.as_object().map_or(0, |fields| fields.len() as u64)
        })
    })
}

/// The credential key names a developer lists.
const CREDENTIAL_KEYS: [&str; 7] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
];

/// The keys of a bundled rule a developer keeps, as the toml crate reads them.
#[derive(Deserialize)]
struct RawRule {
    id: String,
    regex: Option<String>,
    #[serde(default)]
    keywords: Vec<String>,
    path: Option<String>,
}

/// The bundled config as the toml crate reads it, whose other keys it skips.
#[derive(Deserialize)]
struct RawConfig {
    rules: Vec<RawRule>,
}

/// A rule as a developer holds it: its id, its regex and the literals one of which the text
/// must hold.
struct HandRule {
    id: String,
    pattern: String,
    keywords: Vec<String>,
}

/// The bundled config's text read with the toml crate, keeping the rules the regex crate runs
/// (no path gate, a regex it parses as ASCII bytes), then a rule for the credential key names.
/// It leaves out the entropy floor, the allowlists and the PII checks the scrubber adds.
fn hand_rules() -> Vec<HandRule> {
    let config: RawConfig = toml::from_str(BUNDLED).unwrap();
    let mut parser = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build();
    let mut rules: Vec<HandRule> = config
        .rules
        .into_iter()
        .filter(|rule| rule.path.is_none())
        .filter_map(|rule| {
            let pattern = rule.regex.filter(|r| parser.parse(r).is_ok())?;
            Some(HandRule {
                id: rule.id,
                pattern,
                keywords: rule.keywords,
            })
        })
        .collect();
    rules.push(HandRule {
        id: "credential".to_owned(),
        pattern: format!(r"(?i)\b(?:{})\s*[=:]\s*\S+", CREDENTIAL_KEYS.join("|")),
        keywords: CREDENTIAL_KEYS.map(str::to_owned).to_vec(),
    });
    rules
}

/// `pattern` built as the scrubber builds its rules: ASCII classes, and a size limit of 2 GiB
/// past the regex crate's 10 MB default.
fn hand_regex(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(2 << 30)
        .build()
        .unwrap()
}

/// A hand scrubber: the rules built from the config's text, then `text` through them, borrowed
/// when no rule masked anything.
type HandScrub = for<'t> fn(&[HandRule], &'t [u8]) -> Cow<'t, [u8]>;

/// `text` with each rule of `hits` built and applied in turn, its id the token it leaves. A rule
/// that finds nothing allocates nothing, as the scrubber's `None` does.
fn hand_apply<'t>(
    rules: &[HandRule],
    hits: impl IntoIterator<Item = usize>,
    text: &'t [u8],
) -> Cow<'t, [u8]> {
    let mut out = Cow::Borrowed(text);
    for at in hits {
        let rule = &rules[at];
        let found = hand_regex(&rule.pattern);
        if !found.is_match(&out) {
            continue;
        }
        let token = format!("[{}_REDACTED]", rule.id.to_uppercase().replace('-', "_"));
        let masked = found
            .replace_all(&out, NoExpand(token.as_bytes()))
            .into_owned();
        out = Cow::Owned(masked);
    }
    out
}

/// `text` scrubbed by a `RegexSet` over every rule's regex, built as [`hand_regex`] builds one.
fn hand_set_scrub<'t>(rules: &[HandRule], text: &'t [u8]) -> Cow<'t, [u8]> {
    let set = RegexSetBuilder::new(rules.iter().map(|r| r.pattern.as_str()))
        .unicode(false)
        .size_limit(2 << 30)
        .build()
        .unwrap();
    hand_apply(rules, set.matches(text).iter(), text)
}

/// `text` scrubbed as gitleaks reads it: an aho-corasick scan of every rule's literals, then
/// only the rules whose literal is in the text built and applied.
fn hand_gated_scrub<'t>(rules: &[HandRule], text: &'t [u8]) -> Cow<'t, [u8]> {
    let (mut words, mut owners) = (Vec::new(), Vec::new());
    for (at, rule) in rules.iter().enumerate() {
        for word in &rule.keywords {
            words.push(word.as_str());
            owners.push(at);
        }
    }
    let scan = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(&words)
        .unwrap();
    let mut hits: BTreeSet<usize> = scan
        .find_overlapping_iter(text)
        .map(|found| owners[found.pattern().as_usize()])
        .collect();
    hits.extend((0..rules.len()).filter(|&at| rules[at].keywords.is_empty()));
    hand_apply(rules, hits, text)
}

/// The scrubber built from the bundled config's text, then `text` through it, as a digest of
/// the bytes it leaves.
fn scrubbed(text: &[u8]) -> u64 {
    let scrubber = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let out = scrubber.scrub_text_with(text, &mut scratch, &mut report);
    cold::digest(out.as_deref().unwrap_or(text))
}

/// A hand scrubber built from the bundled config's text, then `text` through it, as a digest
/// of the bytes it leaves.
fn hand_scrubbed(scrub: HandScrub, text: &[u8]) -> u64 {
    cold::digest(&scrub(&hand_rules(), text))
}

/// The `cold-scrub` arms. The hand arms read the same config text as the scrubber, and setup
/// holds each side's bytes to the other's. It also holds the scrubber to masking the line that
/// holds a token and to leaving the clean line as it was.
fn cold_arms(arms: &mut Vec<Arm>) {
    let hit: &'static [u8] =
        Vec::leak(line(7, &format!("auth failed token {}", token())).into_bytes());
    let masked = cold::want(move || {
        assert_ne!(
            scrubbed(hit),
            cold::digest(hit),
            "the scrubber left the token in the line"
        );
        hand_scrubbed(hand_set_scrub, hit)
    });
    cold::push(arms, "cold-scrub", Some(masked), move || scrubbed(hit));
    for (name, scrub) in [
        ("cold-scrub-hand", hand_set_scrub as HandScrub),
        ("cold-scrub-gated", hand_gated_scrub),
    ] {
        let want = cold::want(move || scrubbed(hit));
        cold::push(arms, name, Some(want), move || hand_scrubbed(scrub, hit));
    }
    // A line with no keyword: the gated hand scrubber, then grippo's.
    let clean: &'static [u8] = Vec::leak(line(7, "upstream ok").into_bytes());
    let untouched = cold::want(move || {
        let want = hand_scrubbed(hand_gated_scrub, clean);
        assert_eq!(
            want,
            cold::digest(clean),
            "a hand rule masked the clean line"
        );
        want
    });
    cold::push(arms, "cold-scrub-clean", Some(untouched), move || {
        scrubbed(clean)
    });
    let want = cold::want(move || scrubbed(clean));
    cold::push(arms, "cold-scrub-gated-clean", Some(want), move || {
        hand_scrubbed(hand_gated_scrub, clean)
    });
}

fn main() -> ExitCode {
    let mut arms = arms();
    cold_arms(&mut arms);
    instr::run("instr_scrub", &arms)
}
