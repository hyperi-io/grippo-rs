// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/tests.rs
// Purpose:   gitleaks parity over its own test vectors, and the edge rules
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use base64::Engine;
use serde::Deserialize;

use super::rule::{entropy, from_re2};
use super::*;
use crate::sub::scrub::record::KeyVisit;

/// Each field's name, bytes and hint, in write order.
#[cfg(feature = "parse")]
fn field_rows<'f>(
    fields: &'f crate::sub::scrub::parse::Fields<'_>,
) -> Vec<(&'f str, &'f [u8], crate::sub::scrub::parse::Hint)> {
    (0..fields.len())
        .filter_map(|i| Some((fields.name_at(i)?, fields.bytes_at(i)?, fields.hint_at(i)?)))
        .collect()
}

/// Each field's name and bytes, in write order.
#[cfg(feature = "parse")]
fn field_pairs<'f>(fields: &'f crate::sub::scrub::parse::Fields<'_>) -> Vec<(&'f str, &'f [u8])> {
    field_rows(fields)
        .into_iter()
        .map(|(n, b, _)| (n, b))
        .collect()
}

#[derive(Deserialize)]
struct Fixture {
    gitleaks_version: String,
    data: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Vectors {
    tp: Vec<String>,
    fp: Vec<String>,
}

/// The vectors by rule id: joined, base64-decoded, zlib-inflated JSON.
fn vectors() -> BTreeMap<String, Vectors> {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../../../../tests/fixtures/scrub/gitleaks_vectors.json"
    ))
    .unwrap();
    assert_eq!(fixture.gitleaks_version, "v8.30.1");
    let packed: Vec<u8> = base64::engine::general_purpose::STANDARD
        .decode(fixture.data.concat())
        .unwrap();
    let mut json = String::new();
    flate2::read::ZlibDecoder::new(packed.as_slice())
        .read_to_string(&mut json)
        .unwrap();
    serde_json::from_str(&json).unwrap()
}

/// gitleaks' own config writes and reads back the same, and has a schema
/// under `schemars`.
#[test]
fn the_gitleaks_config_reads_back_as_written() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    assert!(config.rules.len() > 100, "{}", config.rules.len());
    let written = serde_json::to_value(&config).unwrap();
    assert_eq!(
        serde_json::from_value::<RuleConfig>(written).unwrap(),
        config
    );
    #[cfg(feature = "schemars")]
    {
        let schema = serde_json::to_value(schemars::schema_for!(RuleConfig)).unwrap();
        assert_eq!(schema["type"], "object", "{schema}");
    }
}

/// The bundled rules are gitleaks' then grippo's own, and grippo's find what
/// gitleaks' miss: a private key cut before its END line, GitHub's 2026
/// installation token and Slack's rotated tokens. Each key-like string is
/// built here, so none sits in the source.
#[test]
fn the_bundled_rules_add_grippos_own_after_gitleaks() {
    let gitleaks = RuleConfig::from_toml(GITLEAKS).unwrap();
    let bundled = RuleConfig::from_toml(BUNDLED).unwrap();
    let ids = |c: &RuleConfig| c.rules.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    let (theirs, ours) = (ids(&gitleaks), ids(&bundled));
    assert_eq!(ours[..theirs.len()], theirs[..]);
    assert!(
        ours[theirs.len()..]
            .iter()
            .all(|id| id.starts_with("grippo-"))
    );
    let bundled = Scrubber::bundled().unwrap();
    let only_gitleaks = Scrubber::new(&gitleaks).unwrap();
    let body = format!("MIIEowIBAAKCAQEA{}", "q7Xz".repeat(24));
    // Built at runtime so the secret scan over this file finds no key block.
    let begin = |kind: &str| format!("{0}BEGIN {kind}PRIVATE KEY{0}", "-".repeat(5));
    let jwt = format!(
        "eyJ{}.{}.{}",
        "hbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "Qm9n5xT7vK2pL8wR4yZ1aB3cD6eF9gH0"
    );
    // A cut a few characters into the body still holds key bytes.
    let short = "MC4CAQAwBQYDK2Vw";
    let key = "grippo-private-key-unterminated";
    let line = format!("MIIEowIBAAKCAQEA{}", "q7Xz".repeat(12));
    let dek = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n";
    for (text, secret, rule) in [
        (
            format!("key: {}\n{body}", begin("RSA ")),
            body.as_str(),
            key,
        ),
        (format!("{} {line} {short}", begin("")), short, key),
        (format!("{}\n{dek}{short}", begin("RSA ")), short, key),
        (
            format!("{} {} {short}", begin("RSA "), dek.replace('\n', " ")),
            short,
            key,
        ),
        (
            format!("{{\"k\":\"{}\\nQUJD\\/{short}\"}}", begin("")),
            short,
            key,
        ),
        (
            format!("{{\"k\":\"{}\\n{body}\"}}", begin("")),
            body.as_str(),
            key,
        ),
        (format!("key: {}\n{short}", begin("")), short, key),
        (
            format!("{{\"k\":\"{}\\n{short}\"}}", begin("EC ")),
            short,
            key,
        ),
        (
            format!("token ghs_123456_{jwt} next"),
            jwt.as_str(),
            "grippo-github-app-installation-token",
        ),
        (
            format!("slack xoxe.xoxb-1-{} next", "MS0yLTE3Njk".repeat(12)),
            "MS0yLTE3Njk",
            "grippo-slack-rotated-access-token",
        ),
        (
            format!("refresh xoxe-1-{} next", "My0xLTE3Njk".repeat(12)),
            "My0xLTE3Njk",
            "grippo-slack-refresh-token",
        ),
    ] {
        let found = |report: &Report| report.entries().any(|e| e.rule == rule);
        let (out, report) = scrub(&bundled, &text);
        let out = out.unwrap_or_else(|| panic!("{text}"));
        assert!(!out.contains(secret), "{out}");
        assert!(found(&report), "{text}");
        let (_, report) = scrub(&only_gitleaks, &text);
        assert!(!found(&report), "{text}");
    }
    // Logged a line at a time, each line of the key after the log line's own start.
    let base64: Vec<char> = ('A'..='Z').chain('a'..='z').chain('0'..='9').collect();
    let line = |n: usize| -> String {
        (0..64)
            .map(|i| base64[(n * 31 + i * 17 + i * i) % 62])
            .collect()
    };
    let mut lines: Vec<String> = (1..13).map(line).collect();
    lines.push("q7XzMIIE9w0==".to_owned());
    for start in [
        "",
        "app: ",
        "INFO ",
        "1. ",
        "    | ",
        "[app] ",
        "# ",
        "2026-12-25T01:00:00Z app ",
    ] {
        for after in [
            "",
            "\n  at com.foo.Bar(Bar.java:12)",
            "\n[app] commit 0123456789abcdef",
            "\n\nuser=bob",
        ] {
            let text = format!(
                "{start}{}\n{start}{}{after}",
                begin("RSA "),
                lines.join(&format!("\n{start}"))
            );
            let (out, _) = scrub(&bundled, &text);
            let out = out.unwrap();
            assert!(!lines.iter().any(|line| out.contains(line)), "{out}");
            assert!(
                out.ends_with(&after[after.len().saturating_sub(4)..]),
                "{out}"
            );
        }
    }
    // A size cap cuts the last line of a key short, or the only one, wherever the text ends.
    let long = lines.concat();
    let last = (12..77).map(|len| &long[..len]).chain([r"q7\/zMIIE9w0=="]);
    let bodies = (0..3).flat_map(|full| last.clone().map(move |last| (full, last)));
    for (start, (full, last)) in ["", "app: ", "[app] "]
        .iter()
        .flat_map(|start| bodies.clone().map(move |body| (start, body)))
    {
        let mut body: Vec<&str> = lines[..full].iter().map(String::as_str).collect();
        body.push(last);
        let body = body.join(&format!("\n{start}"));
        for end in ["", "\n", "\r\n"] {
            let text = format!("{start}{}\n{start}{body}{end}", begin(""));
            let want = format!("{start}[GRIPPO_PRIVATE_KEY_UNTERMINATED_REDACTED]{end}");
            assert_eq!(scrub(&bundled, &text).0, Some(want), "{text}");
        }
    }
    let digest = format!("INFO digest: {}\nINFO next", "9f86d081884c7d65".repeat(4));
    let (out, _) = scrub(&bundled, &format!("{}\n{digest}", begin("")));
    assert!(out.unwrap().ends_with(digest.strip_prefix("INFO").unwrap()));
    let header = format!("{}\n", begin(""));
    for (body, line) in [
        ("", header.as_str()),
        ("app: ", "app: "),
        ("app: MC4CAQAwBQYDK2Vw", "\n"),
        ("", "\r\n"),
        ("", "app: q7Xz\n"),
    ] {
        scrubs_in_linear_time(&bundled, |n: usize| {
            format!("{header}{body}{}x y", line.repeat(n))
        });
    }
    // A bare header gives up at most the next word, never the lines after it.
    let rest = "connection accepted\nINFO retry succeeded";
    let (out, _) = scrub(&bundled, &format!("{}\nINFO {rest}", begin("")));
    assert!(out.is_some_and(|out| out.contains(rest)));
}

#[test]
fn gitleaks_parity_over_every_vector() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let mut failures: Vec<String> = Vec::new();
    let (mut tps, mut fps) = (0, 0);
    for (id, v) in vectors() {
        let want = id.clone();
        let scrubber = ScrubRules::builder()
            .keep(move |r| r.id == want)
            .build(&config)
            .unwrap()
            .policy()
            .allow_marker(AllowMarker::Honour)
            .build()
            .unwrap();
        if scrubber.rules().all(|r| r.layer != Layer::Secret) {
            failures.push(format!("{id}: no such rule in the config"));
            continue;
        }
        let mut scratch = scrubber.scratch();
        for tp in &v.tp {
            tps += 1;
            if scrubber.find_with(tp.as_bytes(), &mut scratch).is_empty() {
                failures.push(format!("{id}: tp missed: {tp:?}"));
            }
        }
        for fp in &v.fp {
            fps += 1;
            let found = scrubber.find_with(fp.as_bytes(), &mut scratch);
            if !found.is_empty() {
                failures.push(format!("{id}: fp found {:?}: {fp:?}", found[0].secret));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} vectors ({tps} tp, {fps} fp) disagree with gitleaks:\n{}",
        failures.len(),
        tps + fps,
        failures.join("\n")
    );
    assert!(tps + fps > 6_000, "only {} vectors decoded", tps + fps);
}

/// A config key grippo doesn't know fails the read, so a misspelt
/// `condition` can't widen an allowlist. gitleaks' own `title`,
/// `minVersion`, `description` and `tags` read, and an older config's one
/// `[rules.allowlist]` is the rule's first allowlist.
#[test]
fn a_config_key_grippo_does_not_know_fails_the_read() {
    for typo in [
        "[[rules]]\nid = \"t\"\nregex = 'x'\n[[rules.allowlists]]\ncondtion = \"AND\"\n",
        "[[rules]]\nid = \"t\"\nregx = 'x'\n",
        "[extend]\nuseDefault = true\n",
    ] {
        assert!(RuleConfig::from_toml(typo).is_err(), "{typo}");
    }
    let own = "title = \"t\"\nminVersion = \"v8\"\n[allowlist]\ndescription = \"d\"\n\
               [[rules]]\nid = \"t\"\ndescription = \"d\"\ntags = [\"a\"]\nregex = 'x'\n";
    assert!(RuleConfig::from_toml(own).is_ok());
    let legacy = "[[rules]]\nid = \"t\"\nregex = 'x'\n[rules.allowlist]\nregexes = ['y']\n\
                  [[rules.allowlists]]\nregexes = ['z']\n";
    let legacy = RuleConfig::from_toml(legacy).unwrap();
    let firsts: Vec<&str> = legacy.rules[0]
        .allowlists
        .iter()
        .map(|a| a.regexes[0].as_str())
        .collect();
    assert_eq!(firsts, ["y", "z"]);
}

#[test]
fn whole_default_set_builds() {
    let s = Scrubber::bundled().unwrap();
    // gitleaks' 222 rules, 5 of them gated on a file path, and grippo's 6, then
    // the PII checks and the credential-field rule's field and text rows.
    let secret = s.rules().filter(|r| r.layer == Layer::Secret).count();
    assert_eq!(secret, 223);
    assert_eq!(s.len(), 223 + PII_RULES.len() + 2);
    assert_eq!(s.skipped().len(), 5);
    assert!(
        s.skipped()
            .iter()
            .all(|k| k.reason == SkipReason::PathGated)
    );
    eprintln!(
        "gitleaks set: {} KiB of compiled regex",
        s.memory_usage() / 1024
    );
    // Strict is the default, and a rule gated on a file path, which text
    // never has, fails no build.
    assert_eq!(Strictness::default(), Strictness::Strict);
    let strict = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
        .unwrap();
    assert_eq!(strict.skipped().len(), 5);
}

/// Each row holds one more search for literals than the row it's set against.
#[test]
fn memory_usage_counts_every_literal_search() {
    let rule = |regex: &str, more: &str| {
        let head = format!("[[rules]]\nid = \"t\"\nregex = '{regex}'\nkeywords = [\"zq\"");
        RuleConfig::from_toml(&(head + more)).unwrap()
    };
    let (plain, led) = ("zq[0-9]{8}", "[a-z]{0,8}zq[0-9]{8}");
    let stop = "]\n[[rules.allowlists]]\nstopwords = [\"example\"]";
    let command = RuleSpec::opt_in("windows-net-use-password").unwrap();
    let mut worded = command.clone();
    (worded.command, worded.regex) = (None, Some("net".to_owned()));
    let of = |rule: RuleSpec| {
        let mut config = RuleConfig::default();
        config.rules.push(rule);
        config
    };
    // What a build holds past its rules' own regexes.
    let held = |config: &RuleConfig| {
        let rules = ScrubRules::new(config).unwrap();
        let regexes = rules.0.rules.iter().map(|r| match &r.matcher {
            rule::Matcher::Regex(regex) => regex.memory_usage(),
            rule::Matcher::Command(_) => 0,
        });
        rules.memory_usage() - regexes.sum::<usize>()
    };
    let mut missed = Vec::new();
    for (what, with, without) in [
        ("keywords", rule(plain, ", \"longer\"]"), rule(plain, "]")),
        ("keyword starts", rule(led, "]"), rule(plain, "]")),
        ("stopwords", rule(plain, stop), rule(plain, "]")),
        ("commands", of(command), of(worded)),
    ] {
        if held(&with) <= held(&without) {
            missed.push(what);
        }
    }
    assert_eq!(missed, NONE);
}

/// `config` compiled leniently, a rule that can't run listed in `skipped()`.
fn lenient(config: &RuleConfig) -> ScrubRules {
    ScrubRules::builder()
        .strictness(Strictness::Lenient)
        .build(config)
        .unwrap()
}

fn scrub(s: &Scrubber, text: &str) -> (Option<String>, Report) {
    let mut scratch = s.scratch();
    let mut report = s.report();
    let out = s
        .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
        .map(|b| String::from_utf8(b).unwrap());
    (out, report)
}

const EMAIL: &str = r#"
    [[rules]]
    id = "email"
    regex = '''[a-z]+@[a-z]+\.com'''
"#;

#[test]
fn hash_tokens_match_the_known_answers() {
    let config = RuleConfig::from_toml(EMAIL).unwrap();
    for (key, token) in [
        (
            HashKey::new_short(b"fleet-key".to_vec()),
            "[EMAIL_9743fab4ac082f3864e0dbb56f8a2115]",
        ),
        // Longer than the 128-byte block, so HMAC hashes the key first.
        (
            HashKey::new(vec![b'x'; 200]),
            "[EMAIL_2639fb8ba04dbc722f378b163b660d7e]",
        ),
    ] {
        let s = ScrubRules::new(&config)
            .and_then(|rules| {
                rules
                    .policy()
                    .redaction(Redaction::Hash(key.unwrap()))
                    .build()
            })
            .unwrap();
        let (out, report) = scrub(&s, "to alice@example.com.");
        assert_eq!(out.as_deref(), Some(&*format!("to {token}.")));
        assert!(report.changed());
    }
    let key = HashKey::new_short(b"fleet-key".to_vec()).unwrap();
    assert_eq!(format!("{key:?}"), "HashKey(9 bytes)");
}

/// A bearer token hashes the same whatever case the word before it is in, which stays as written.
#[test]
fn a_bearer_token_hashes_the_same_in_any_case() {
    let key = HashKey::new_short(b"fleet-key".to_vec()).unwrap();
    let policy = ScrubRules::bundled().unwrap().policy();
    let s = policy.redaction(Redaction::Hash(key)).build().unwrap();
    let alone = "[CREDENTIAL_FIELD_a527bfcccf60fd8136d613bd1bca5034]";
    let named = "[CREDENTIAL_FIELD_abe1c76c123b90ef9444ccdd5e5437d6]";
    for word in ["Bearer", "bearer", "BEARER"] {
        for (text, want) in [
            (format!("{word} hunter2xyz"), format!("{word} {alone}")),
            (
                format!("X-Up: {word} hunter2xyz"),
                format!("X-Up: {word} {alone}"),
            ),
            (
                format!("Authorization: {word} hunter2xyz"),
                format!("Authorization: {named}"),
            ),
            (format!("token={word} hunter2xyz"), format!("token={named}")),
            (
                format!("password: \"{word} hunter2xyz\""),
                format!("password: \"{named}\""),
            ),
        ] {
            let (out, _) = scrub(&s, &text);
            assert_eq!(out, Some(want), "{text}");
        }
    }
}

/// A key under 16 bytes takes the opt-out, and an empty one nothing.
#[test]
fn a_short_hash_key_needs_the_opt_out() {
    use crate::sub::scrub::scrub::MIN_HASH_KEY;
    for (len, new, short) in [
        (0, false, false),
        (1, false, true),
        (MIN_HASH_KEY - 1, false, true),
        (MIN_HASH_KEY, true, true),
        (200, true, true),
    ] {
        let key = vec![b'k'; len];
        assert_eq!(HashKey::new(key.clone()).is_some(), new, "{len} bytes");
        assert_eq!(HashKey::new_short(key).is_some(), short, "{len} bytes");
    }
}

#[test]
fn hash_token_is_hmac_sha384_cut_to_32_hex() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "password"
        regex = '''hunter2'''
        "#,
    )
    .unwrap();
    let s = ScrubRules::new(&config)
        .and_then(|rules| {
            rules
                .policy()
                .redaction(Redaction::Hash(
                    HashKey::new_short(b"grippo-test-key".to_vec()).unwrap(),
                ))
                .build()
        })
        .unwrap();
    let (out, _) = scrub(&s, "hunter2");
    assert_eq!(
        out.as_deref(),
        Some("[PASSWORD_da89a6cbe8515e1d3d60e426007c8421]")
    );
    assert_eq!(
        crate::sub::scrub::scrub::HASH_ALGORITHM,
        "hmac-sha384-keyed-truncated-to-32-hex"
    );
}

/// Hash redaction writes the token for a credential in text that it writes
/// for the same value in a field, quotes and JSON escapes read as a field's
/// value is, and a second scrub leaves those tokens as they are.
#[cfg(feature = "scrub-json")]
#[test]
fn a_text_credential_hashes_as_its_field_does() {
    let key = HashKey::new(b"text-and-field-16".to_vec()).unwrap();
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    let field = |secret: &str| (serde_json::json!({ "password": secret }), "/password");
    let (basic, bearer) = ("Basic dXNlcjpwYXNz", "Bearer abcDEF123456");
    let pair = |v: &str| (serde_json::json!({"name": "auth", "value": v}), "/value");
    let flag = |v: &str| (serde_json::json!({"args": ["--auth", v]}), "/args/1");
    for (text, (mut value, pointer)) in [
        ("login password=hunter2 ok", field("hunter2")),
        ("login password='hunter2' ok", field("hunter2")),
        (
            r#"{"password":"hun\"ter2","user":"bob"}"#,
            field("hun\"ter2"),
        ),
        (r#""password=""hunter2""","x""#, field("hunter2")),
        (r#"password=""hunter2"""#, field("hunter2")),
        (r#"password=""hunter2"#, field("hunter2")),
        (
            r#"{"m":"a=\"password=\"\"hunter2\"\"\""}"#,
            field("hunter2"),
        ),
        ("dsn postgres://svc:hunter2@db/app", field("hunter2")),
        ("Authorization: Basic dXNlcjpwYXNz", pair(basic)),
        ("Authorization: Basic dXNlcjpwYXNz", flag(basic)),
        ("sent Bearer abcDEF123456 ok", pair(bearer)),
        ("sent Bearer abcDEF123456 ok", flag(bearer)),
        (
            r#"{"argv":["mysql","--password","hunter2"]}"#,
            (
                serde_json::json!({"args": ["--password", "hunter2"]}),
                "/args/1",
            ),
        ),
    ] {
        assert!(s.scrub_value_with(&mut value, &mut scratch, &mut report));
        let token = value
            .pointer(pointer)
            .and_then(|v| v.as_str())
            .unwrap()
            .to_owned();
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8(out.unwrap()).unwrap();
        let again = s.scrub_text_with(out.as_bytes(), &mut scratch, &mut report);
        if !out.contains(&token) || again.is_some() {
            wrong.push(format!("{text} -> {out}, {token}, again {again:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A scheme credential is masked whole under any name, an empty one or none,
/// and an empty sibling or pair name never hides it, under the FIELD layer
/// alone and under every layer. A scheme with no credential after it is kept.
#[cfg(feature = "scrub-json")]
#[test]
fn a_scheme_credential_is_masked_under_any_name_or_none() {
    use serde_json::json;

    let mask = json!(CREDENTIAL_MASK);
    let rows = [
        (
            r#"{"name":"","value":"Basic dXNlcjpwYXNz"}"#,
            "/value",
            &mask,
        ),
        (
            r#"{"name":"","value":"Bearer abcDEF123456"}"#,
            "/value",
            &mask,
        ),
        (
            r#"{"args":[["","Basic dXNlcjpwYXNz"]]}"#,
            "/args/0/1",
            &mask,
        ),
        (
            r#"{"args":[["","Bearer abcDEF123456"]]}"#,
            "/args/0/1",
            &mask,
        ),
        (r#"{"":"Basic dXNlcjpwYXNzd29yZA=="}"#, "/", &mask),
        (
            r#"{"name":"","value":"Basic tier"}"#,
            "/value",
            &json!("Basic tier"),
        ),
        (
            r#"{"name":"region","value":"us-east-1"}"#,
            "/value",
            &json!("us-east-1"),
        ),
    ];
    // A root list, which a layered ndjson record isn't, as a value and raw JSON.
    let root = r#"["Basic dXNlcjpwYXNzd29yZA=="]"#;
    for layers in [Layers::FIELD, Layers::ALL] {
        let s = policy_of(layers, &[], &[]);
        for (text, pointer, want) in rows {
            assert_any_order_by(&s, &[(text, &[(pointer, want.clone())])]);
        }
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut value: serde_json::Value = serde_json::from_str(root).unwrap();
        s.scrub_value_with(&mut value, &mut scratch, &mut report);
        let raw = s.scrub_json_with(root.as_bytes(), &mut scratch, &mut report);
        let raw: serde_json::Value = serde_json::from_slice(&raw.unwrap()).unwrap();
        assert_eq!((&value, &raw), (&json!([mask]), &json!([mask])), "{root}");
    }
}

#[test]
fn mask_observe_and_report_kinds() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "api-key"
        regex = '''key=([a-z0-9]+)'''
        entropy = 1.0

        [[rules.allowlists]]
        stopwords = ["example"]
        "#,
    )
    .unwrap();
    let text = "key=ab key=x9q2 key=myexample key=z7k1";
    let mask = Scrubber::new(&config).unwrap();
    let (out, report) = scrub(&mask, text);
    assert_eq!(
        out.as_deref(),
        Some("key=ab key=[API_KEY_REDACTED] key=myexample key=[API_KEY_REDACTED]")
    );
    assert_eq!(report.count("api-key", FindKind::Redacted), 2);
    assert_eq!(report.count("api-key", FindKind::LowEntropy), 1);
    assert_eq!(report.count("api-key", FindKind::AllowlistedValue), 1);
    let entries: Vec<(&str, &str, &str, u32)> = report
        .entries()
        .map(|e| (e.rule, e.layer.as_str(), e.kind.as_str(), e.count))
        .collect();
    assert_eq!(
        entries,
        [
            ("api-key", "secret", "redacted", 2),
            ("api-key", "secret", "allowlisted_value", 1),
            ("api-key", "secret", "low_entropy", 1),
        ]
    );

    let observe = ScrubRules::new(&config)
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap();
    let (out, report) = scrub(&observe, text);
    assert_eq!(out, None);
    assert!(!report.changed());
    assert_eq!(report.count("api-key", FindKind::Observed), 2);
    assert_eq!(report.count("api-key", FindKind::Redacted), 0);

    let (out, mut report) = scrub(&mask, "nothing here");
    assert_eq!(out, None);
    assert!(report.is_empty());
    report.clear();
    assert!(report.is_empty() && !report.changed());
}

#[test]
fn overlapping_secrets_become_one_token() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "long"
        regex = '''tok_[a-z]{6}'''

        [[rules]]
        id = "short"
        regex = '''_[a-z]{3}'''
        "#,
    );
    let (out, report) = scrub(&s, "a tok_abcdef b");
    assert_eq!(out.as_deref(), Some("a [LONG_REDACTED] b"));
    assert_eq!(report.count("short", FindKind::Redacted), 1);
}

/// A secret takes the combining marks after its last letter, so none is left
/// to sit on the token's `]`.
#[test]
fn a_secret_takes_the_combining_marks_after_it() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''tok_[a-z]+'''
        "#,
    );
    for (text, want) in [
        ("a tok_cafe\u{301} b", "a [T_REDACTED] b"),
        ("a tok_cafe\u{301}\u{323}\u{20dd}", "a [T_REDACTED]"),
        ("a tok_cafe\u{e9} b", "a [T_REDACTED]\u{e9} b"),
        ("a tok_cafe \u{301}", "a [T_REDACTED] \u{301}"),
    ] {
        assert_eq!(scrub(&s, text).0.as_deref(), Some(want), "{text:?}");
    }
}

/// A gitleaks rule reads a space of any script as `\s`: after a secret that
/// must end at white space, and around the `=` before one. The bytes written
/// back keep the space as it was.
#[test]
fn a_rule_reads_white_space_of_any_script_as_white_space() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let only = |id: &'static str| {
        ScrubRules::builder()
            .keep(move |r| r.id == id)
            .build(&config)
            .and_then(|rules| rules.policy().build())
            .unwrap()
    };
    let (adobe, algolia) = (only("adobe-client-secret"), only("algolia-api-key"));
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..32_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let spaces = [
        ' ', '\u{85}', '\u{a0}', '\u{2009}', '\u{2028}', '\u{202f}', '\u{3000}',
    ];
    for space in spaces {
        let text = format!("id p8e-{run}{space}next \u{e9}");
        let want = format!("id [ADOBE_CLIENT_SECRET_REDACTED]{space}next \u{e9}");
        assert_eq!(scrub(&adobe, &text).0, Some(want), "{space:?}");
        let text = format!("algolia_key{space}={space}{run}{space}next");
        let want = format!("algolia_key{space}={space}[ALGOLIA_API_KEY_REDACTED]{space}next");
        assert_eq!(scrub(&algolia, &text).0, Some(want), "{space:?}");
    }
    // A byte that isn't UTF-8 stays, and isn't read as a space.
    let text = [b"id p8e-", run.as_bytes(), b"\xa0next"].concat();
    let mut scratch = adobe.scratch();
    assert_eq!(adobe.find_with(&text, &mut scratch), [] as [Finding<'_>; 0]);
}

#[test]
fn strict_fails_and_lenient_lists_a_bad_rule() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "bad"
        regex = '''(unclosed'''

        [[rules]]
        id = "good"
        regex = '''x'''
        "#,
    )
    .unwrap();
    assert!(Scrubber::new(&config).is_err());
    let lenient = lenient(&config).policy().build().unwrap();
    let secret = lenient.rules().filter(|r| r.layer == Layer::Secret);
    assert_eq!(secret.count(), 1);
    assert_eq!(lenient.skipped()[0].target, SkipTarget::Rule("bad".into()));
    assert!(matches!(
        lenient.skipped()[0].reason,
        SkipReason::BadRegex(_)
    ));
    let strict = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&config)
        .and_then(|rules| rules.policy().build());
    match strict {
        Err(ScrubError::Skipped { target, .. }) => {
            assert_eq!(target, SkipTarget::Rule("bad".into()));
        }
        other => panic!("a strict build fails on the bad rule: {other:?}"),
    }
}

const NONE: [&str; 0] = [];

fn one_rule(toml: &str) -> Scrubber {
    Scrubber::new(&RuleConfig::from_toml(toml).unwrap()).unwrap()
}

fn secrets(s: &Scrubber, text: &str) -> Vec<String> {
    let mut scratch = s.scratch();
    s.find_with(text.as_bytes(), &mut scratch)
        .into_iter()
        .map(|f| text[f.secret].to_owned())
        .collect()
}

#[test]
fn secret_is_the_first_non_empty_group_else_the_named_one() {
    let first = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''(x)?key=([a-z]+)'''
        keywords = ["key="]
        "#,
    );
    assert_eq!(secrets(&first, "key=abc"), ["abc"]);
    // `key=abc` after the secret `x` is searched again and matches too.
    assert_eq!(secrets(&first, "xkey=abc"), ["x", "abc"]);
    let named = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''(x)?key=([a-z]+)'''
        secretGroup = 2
        "#,
    );
    assert_eq!(secrets(&named, "xkey=abc"), ["abc"]);
}

#[test]
fn a_secret_group_that_took_no_part_masks_the_whole_match() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''token=(?:"([^"]+)"|(\S+))'''
        secretGroup = 1
        "#,
    );
    for (text, secret) in [
        ("token=aaaabbbbcccc", "token=aaaabbbbcccc"),
        (r#"token="aaaabbbbcccc""#, "aaaabbbbcccc"),
    ] {
        assert_eq!(secrets(&s, text), [secret], "{text}");
        let mut scratch = s.scratch();
        let mut report = s.report();
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8(out.expect(text)).unwrap();
        assert!(!out.contains("aaaabbbbcccc"), "{text} -> {out}");
    }
    // The entropy floor reads the secret, so a match with no secret group is
    // masked whatever the whole match's entropy.
    let floored = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''token=(?:"([^"]+)"|(\S+))'''
        secretGroup = 1
        entropy = 4.5
        "#,
    );
    assert_eq!(
        secrets(&floored, "token=aaaabbbbcccc"),
        ["token=aaaabbbbcccc"]
    );
    assert_eq!(secrets(&floored, r#"token="aaaabbbbcccc""#), NONE);
}

#[test]
fn a_secret_group_past_the_regex_skips_the_rule() {
    let toml = r#"
        [[rules]]
        id = "t"
        regex = '''(x)key=([a-z]+)'''
        secretGroup = 3
        "#;
    let config = RuleConfig::from_toml(toml).unwrap();
    let lenient = lenient(&config);
    let [skipped] = lenient.skipped() else {
        panic!("{:?}", lenient.skipped());
    };
    assert_eq!(skipped.target, SkipTarget::Rule("t".into()));
    assert_eq!(
        skipped.reason,
        SkipReason::NoSecretGroup {
            group: 3,
            groups: 2
        }
    );
    let strict = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&config);
    assert!(strict.is_err());
}

#[test]
fn a_rule_reads_on_from_the_end_of_each_secret() {
    for (regex, text, found, out) in [
        // The text after a secret starts the next match.
        (
            r"k=([a-z]+) k",
            "k=aa k=bb k",
            &["aa", "bb"][..],
            "k=[T] k=[T] k",
        ),
        // A secret at the match start, and a secret touching the last.
        (r"([a-z]+)=k", "aa=kbb=k", &["aa", "kbb"], "[T]=[T]=k"),
        (r"(a|b)b?", "abb", &["a", "b", "b"], "[T]"),
        // An empty match moves on a character.
        ("z*", "ab", &["", "", ""], "ab"),
    ] {
        let s = one_rule(&format!("[[rules]]\nid = \"t\"\nregex = '''{regex}'''"));
        assert_eq!(secrets(&s, text), found, "{regex} on {text}");
        let mut scratch = s.scratch();
        let mut report = s.report();
        let scrubbed = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let scrubbed = scrubbed.map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap());
        assert_eq!(
            scrubbed.replace("[T_REDACTED]", "[T]"),
            out,
            "{regex} on {text}"
        );
    }
}

#[test]
fn keywords_gate_the_regex_without_case() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''[0-9]{4}'''
        keywords = ["PIN"]
        "#,
    );
    assert_eq!(secrets(&s, "pin 1234"), ["1234"]);
    assert_eq!(secrets(&s, "Pin 1234"), ["1234"]);
    assert_eq!(secrets(&s, "code 1234"), NONE);
    // Short keywords and digest-prefix cuts: masked on a match, left on a near miss.
    let mut wrong = Vec::new();
    for (keyword, regex, text, masked) in [
        ("q", "q([a-z]{8})", "id qabcdefgh", true),
        ("q", "q([a-z]{8})", "id xabcdefgh", false),
        ("=", "=([a-z]{8})", "a =sha256:abcdefgh", true),
        ("=", "=([a-z]{8})", "a sha256:abcdefgh", false),
        ("k9", "k9([a-z]{8})", "x k9abcdefgh", true),
        ("k9", "k9([a-z]{8})", "x k8abcdefgh", false),
        ("k=", "k=([a-z]{8})", "x k=sha1:abcdefgh", true),
        ("k=", "k=([a-z]{8})", "x k=sha1abcdefgh", false),
        (" k", " k([a-z]{8})", "x sha256:kabcdefgh", true),
        (" k", " k([a-z]{8})", "xsha256:kabcdefgh", false),
        ("a k", "a k([a-z]{8})", "a sha1:kabcdefgh", true),
        ("a k", "a k([a-z]{8})", "a sha1kabcdefgh", false),
        ("a k", "a k([a-z]{8})", "a md5:sha1:kabcdefgh", true),
        ("a key", "a key([a-z]{8})", "a sha256:keyabcdefgh", true),
        ("ab k", "ab k([a-z]{8})", "ab sha256:kabcdefgh", true),
        ("tok", "tok=([a-z]{8})", "tok=MD5:sha1:abcdefgh", true),
        ("tok", "tok=([a-z]{8})", "tok=md5sha1:abcdefgh", false),
    ] {
        let toml =
            format!("[[rules]]\nid = \"t\"\nregex = '''{regex}'''\nkeywords = [\"{keyword}\"]\n");
        let rules = ScrubRules::new(&RuleConfig::from_toml(&toml).unwrap()).unwrap();
        let s = rules.policy().layers(Layers::SECRET).build().unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let held = out
            .as_deref()
            .is_none_or(|o| o.windows(8).any(|w| w == b"abcdefgh"));
        if held == masked || out.is_some() != masked {
            wrong.push(format!("{keyword:?} {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn entropy_at_the_threshold_is_dropped() {
    // "ab" has entropy exactly 1.0.
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''k=([a-z]+)'''
        entropy = 1.0
        "#,
    );
    assert_eq!(secrets(&s, "k=ab"), NONE);
    assert_eq!(secrets(&s, "k=abc"), ["abc"]);
}

#[test]
fn entropy_is_bits_a_character_past_ascii_too() {
    for (text, want) in [
        ("", 0.0),
        ("aaaa", 0.0),
        ("éé", 0.0),
        ("密密密", 0.0),
        ("aé", 1.0),
        ("abcd", 2.0),
        ("éüñß", 2.0),
    ] {
        let got = entropy(text.as_bytes());
        assert!((got - want).abs() < 1e-12, "{text}: {got}");
    }
    // One letter repeated is under any floor.
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''k=(\S+)'''
        entropy = 0.4
        "#,
    );
    assert_eq!(secrets(&s, "k=éé"), NONE);
    assert_eq!(secrets(&s, "k=éü"), ["éü"]);
}

#[test]
fn gitleaks_allow_skips_only_its_own_line() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "t"
        regex = '''tok_[a-z]+'''
        "#,
    )
    .unwrap();
    // By default the marker is text like any other: a log writer controls it.
    let ignored = Scrubber::new(&config).unwrap();
    assert_eq!(secrets(&ignored, "tok_abc # gitleaks:allow"), ["tok_abc"]);
    let s = ScrubRules::new(&config)
        .and_then(|rules| rules.policy().allow_marker(AllowMarker::Honour).build())
        .unwrap();
    assert_eq!(secrets(&s, "tok_abc # gitleaks:allow"), NONE);
    assert_eq!(
        secrets(&s, "tok_abc # gitleaks:allow\ntok_def"),
        ["tok_def"]
    );
}

#[test]
fn allowlists_by_target_and_condition() {
    let s = one_rule(
        r#"
        [allowlist]
        stopwords = ["EXAMPLE"]

        [[rules]]
        id = "t"
        regex = '''(?:k|key)=([a-z]+)'''

        [[rules.allowlists]]
        regexTarget = "match"
        regexes = ['''^key=''']

        [[rules.allowlists]]
        regexTarget = "line"
        condition = "AND"
        regexes = ['''test''']
        stopwords = ["dummy"]

        [[rules.allowlists]]
        condition = "AND"
        regexes = ['''.''']
        paths = ['''.*''']
        "#,
    );
    // The global stopword, matched without case.
    assert_eq!(secrets(&s, "k=myexamplething"), NONE);
    // The match target.
    assert_eq!(secrets(&s, "key=abc"), NONE);
    // AND: the line regex alone isn't enough, the stopword must hold too.
    assert_eq!(secrets(&s, "test k=abc"), ["abc"]);
    assert_eq!(secrets(&s, "test k=dummyabc"), NONE);
    // AND with a path check never allows log text.
    assert_eq!(secrets(&s, "k=zzz"), ["zzz"]);
}

#[test]
fn path_gated_rules_are_left_out() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "p"
        path = '''\.pem$'''
        regex = '''x'''
        "#,
    );
    assert!(s.rules().all(|r| r.id != "p"));
    assert_eq!(s.skipped()[0].reason, SkipReason::PathGated);
}

#[test]
fn re2_braces_that_open_no_repeat_are_literals() {
    for (re2, ours) in [
        (r"a{2}", r"a{2}"),
        (r"a{2,}", r"a{2,}"),
        (r"a{2,5}", r"a{2,5}"),
        (r"\${{[^}]+}}", r"\$\{\{[^}]+}}"),
        (r"^\$(?:\d+|{\d+})$", r"^\$(?:\d+|\{\d+})$"),
        (r"a{,5}", r"a\{,5}"),
        (r"a\{x", r"a\{x"),
        (r"[{]x", r"[{]x"),
        (r"[]{]x", r"[]{]x"),
        (r"[^]{]x", r"[^]{]x"),
        (r"[[:alpha:]{]x{", r"[[:alpha:]{]x\{"),
        (r"é{", r"é\{"),
    ] {
        assert_eq!(from_re2(re2), ours, "{re2}");
    }
}

#[test]
fn rules_run_ascii_only_as_re2_does() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''k=(\w+)'''
        "#,
    );
    // \w stops at the first non-ASCII byte.
    assert_eq!(secrets(&s, "k=abcé"), ["abc"]);
}

#[test]
fn scrub_field_redacts_credential_names_and_honours_exceptions() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "tok"
        regex = '''tok_[a-z0-9]{6}'''
        "#,
    )
    .unwrap();
    let s = ScrubRules::new(&config)
        .and_then(|rules| {
            rules
                .policy()
                .except_fields([
                    "event_data.TokenElevationType",
                    "audit.*",
                    r#"labels["app.password"]"#,
                    r#"["vault.x"].*"#,
                ])
                .build()
        })
        .unwrap();
    let mut scratch = s.scratch();
    let mut report = s.report();
    let mut field = |path: &[&str], value: &str, report: &mut Report| {
        s.scrub_field_with(path, value.as_bytes(), &mut scratch, report)
            .map(|b| String::from_utf8(b).unwrap())
    };

    // A quoted key is one key: it excepts that key and not the nesting its dots spell.
    let mask = Some("[CREDENTIAL_FIELD_REDACTED]");
    assert_eq!(
        field(&["labels", "app.password"], "hunter2", &mut report),
        None
    );
    assert_eq!(
        field(&["vault.x", "password"], "hunter2", &mut report),
        None
    );
    assert_eq!(
        field(&["labels", "app", "password"], "hunter2", &mut report).as_deref(),
        mask
    );
    assert_eq!(
        field(&["vault", "x", "password"], "hunter2", &mut report).as_deref(),
        mask
    );
    report.clear();

    assert_eq!(
        field(&["db", "password"], "hunter2", &mut report).as_deref(),
        Some("[CREDENTIAL_FIELD_REDACTED]")
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);
    assert!(report.changed());
    report.clear();

    // A bare `key` counts only under a parent that qualifies it.
    assert!(field(&["tls", "key"], "abc", &mut report).is_some());
    assert_eq!(field(&["kafka", "key"], "abc", &mut report), None);
    report.clear();

    // A credential name anywhere above the value masks it, as the walk masks
    // a value below a credential list or object.
    for (path, want) in [
        (&["password", "a"][..], mask),
        (&["credentials", "db", "current"], mask),
        (&["db", "password", "x", "y"], mask),
        (&["audit", "password", "a"], None),
        (&["region", "a"], None),
        (&["config", "db", "host"], None),
    ] {
        let got = field(path, "hunter2Zx9q", &mut report);
        assert_eq!(got.as_deref(), want, "{path:?}");
    }
    report.clear();

    // The exception beats the credential name.
    assert_eq!(field(&["audit", "password"], "hunter2", &mut report), None);
    assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 1);
    report.clear();

    // A name that only starts with a term isn't a credential.
    assert_eq!(
        field(&["event_data", "PasswordLastSet"], "%%1794", &mut report),
        None
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 0);
    report.clear();

    // A secret under an excepted path is counted, not redacted.
    assert_eq!(field(&["audit", "msg"], "tok_abc123", &mut report), None);
    assert_eq!(report.count("tok", FindKind::ExceptedField), 1);
    // `audit.*` covers fields below `audit`, not `audit` itself.
    assert_eq!(
        field(&["audit"], "tok_abc123", &mut report).as_deref(),
        Some("[TOK_REDACTED]")
    );
    report.clear();

    // Any other field goes through the secret layer.
    assert_eq!(
        field(&["message"], "x tok_abc123 y", &mut report).as_deref(),
        Some("x [TOK_REDACTED] y")
    );
    assert_eq!(field(&["message"], "nothing", &mut report), None);
    // An empty credential value has nothing to hide.
    assert_eq!(field(&["password"], "", &mut report), None);
}

/// Observing the credential-field rule counts the field and leaves it to the
/// other layers, which still redact what they find in it, a list under the
/// name included.
#[cfg(feature = "scrub-json")]
#[test]
fn an_observed_credential_field_is_still_read_by_the_other_layers() {
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().observe_rules([FIELD_RULE]).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut record = serde_json::json!({
        "password": "alice@example.com",
        "passwords": ["mail bob@example.org"]
    });
    assert!(s.scrub_value_with(&mut record, &mut scratch, &mut report));
    assert_eq!(
        record,
        serde_json::json!({
            "password": "[EMAIL_REDACTED]",
            "passwords": ["mail [EMAIL_REDACTED]"]
        })
    );
    assert!(report.count(FIELD_RULE, FindKind::Observed) >= 2);
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 0);
    assert_eq!(report.count("email", FindKind::Redacted), 2);
}

/// A pair's first string is a value as well as a name, so the other layers
/// read it. With the FIELD layer off it names nothing.
#[cfg(feature = "scrub-json")]
#[test]
fn a_pairs_name_is_scrubbed_and_names_only_with_the_field_layer() {
    let pair = || serde_json::json!({"h": [["alice@example.com password", "hunter2"]]});
    let all = Scrubber::new(&RuleConfig::default()).unwrap();
    let pii = ScrubRules::builder()
        .layers(Layers::PII)
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    for (s, value) in [(&all, "[CREDENTIAL_FIELD_REDACTED]"), (&pii, "hunter2")] {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut record = pair();
        assert!(s.scrub_value_with(&mut record, &mut scratch, &mut report));
        assert_eq!(
            record,
            serde_json::json!({"h": [["[EMAIL_REDACTED] password", value]]})
        );
    }
}

#[test]
fn layers_switch_off_one_at_a_time() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "tok"
        regex = '''tok_[a-z0-9]{6}'''
        "#,
    )
    .unwrap();
    let field_only = ScrubRules::builder()
        .layers(Layers::FIELD)
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    assert!(field_only.rules().all(|r| r.layer == Layer::Field));
    let mut scratch = field_only.scratch();
    let mut report = field_only.report();
    assert!(
        field_only
            .scrub_field_with(&["password"], b"x", &mut scratch, &mut report)
            .is_some()
    );
    assert_eq!(
        field_only.scrub_field_with(&["m"], b"tok_abc123", &mut scratch, &mut report),
        None
    );

    let secret_only = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let mut scratch = secret_only.scratch();
    let mut report = secret_only.report();
    assert_eq!(
        secret_only.scrub_field_with(&["password"], b"x", &mut scratch, &mut report),
        None
    );
    assert_eq!(
        Layers::SECRET
            .with(Layers::FIELD)
            .with(Layers::PII)
            .with(Layers::TEXT),
        Layers::ALL
    );
}

/// A key memo answers for a key only from what it read for that key under
/// the same rules: two keys a byte apart never share an answer.
#[test]
fn a_key_memo_answers_only_for_the_key_it_read() {
    for len in 1..=MEMO_KEY {
        let key = vec![b'a'; len];
        for at in 0..len {
            let mut other = key.clone();
            other[at] = b'b';
            assert_ne!(key_words(&key), key_words(&other), "{len} bytes, at {at}");
        }
    }
    let mut memo = KeyMemo::default();
    let yes = |key: &[u8], memo: &mut KeyMemo, owner| {
        memo.answer(owner, key, KeyMemo::RULED_OUT, || KeyMemo::RULED_OUT) != 0
    };
    let no = |key: &[u8], memo: &mut KeyMemo, owner| {
        memo.answer(owner, key, KeyMemo::RULED_OUT, || 0) != 0
    };
    assert!(yes(b"rows", &mut memo, 1));
    assert!(no(b"rows", &mut memo, 1), "read once");
    assert!(!no(b"rowz", &mut memo, 1), "another key");
    assert!(!no(b"rows", &mut memo, 2), "other rules");
    let long = [b'k'; MEMO_KEY + 1];
    assert!(yes(&long, &mut memo, 2));
    assert!(
        !no(&long, &mut memo, 2),
        "a key too long to hold is read each time"
    );
    // More keys than slots: each answers for itself, held or read again.
    let even = |n: usize| u8::from(n.is_multiple_of(2)) * KeyMemo::RULED_OUT;
    for round in 0..2 {
        for n in 0..4 * KeyMemo::SLOTS {
            let key = format!("key_{n}");
            let got = memo.answer(3, key.as_bytes(), KeyMemo::RULED_OUT, || even(n));
            assert_eq!(got, even(n), "{key}, round {round}");
        }
    }
}

/// Placing a path, or entering it a key at a time, reads each of its names
/// as `reads_name` reads the whole path to it, whatever the last path shared
/// and whichever policy placed it.
#[test]
fn scope_levels_read_each_name_as_its_whole_path_does() {
    let many: Vec<String> = (0..70).map(|i| format!("w{i}.k{i}")).collect();
    let many_below: Vec<String> = many.iter().map(|p| format!("{p}.*")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let many_below: Vec<&str> = many_below.iter().map(String::as_str).collect();
    let policies: [(&[&str], &[&str]); 6] = [
        (&[], &["a.b", "a.c.*"]),
        (&["a.b"], &[]),
        (&["a.*", "x.y.z"], &["a.b.c", "a.d.*"]),
        (&["caf\u{e9}.k"], &["caf\u{e9}.k.z"]),
        (&many, &many_below[..66]),
        (&many_below, &many),
    ];
    let scrubbers: Vec<Scrubber> = policies
        .iter()
        .map(|(only, except)| {
            let b = ScrubRules::builder()
                .build(&RuleConfig::default())
                .unwrap()
                .policy();
            let b = if only.is_empty() {
                b
            } else {
                b.only_fields(*only)
            };
            b.except_fields(*except).build().unwrap()
        })
        .collect();
    let deep = |n: usize| (0..n).map(|i| ["a", "b", "c", "d"][i % 4]).collect();
    let paths: Vec<Vec<&str>> = vec![
        vec![],
        vec!["a"],
        vec!["a", "b"],
        vec!["a", "b", "c"],
        vec!["a", "b", "c", "d"],
        vec!["a", "c"],
        vec!["a", "c", "x"],
        vec!["a", "d", "e"],
        vec!["x", "y", "z", "q"],
        vec!["x", "y"],
        vec!["cafe\u{301}", "k"],
        vec!["caf\u{e9}", "k", "z"],
        vec!["w65", "k65"],
        vec!["w65", "k64", "q"],
        vec!["w3", "k3", "q", "r"],
        deep(17),
        deep(40),
        deep(2),
        vec![],
    ];
    let (mut levels, mut stopped) = (ScopeLevels::default(), ScopeLevels::default());
    for round in 0..2 {
        for (p, s) in scrubbers.iter().enumerate() {
            for path in &paths {
                let at = |visit: KeyVisit<'_>| path.iter().try_for_each(|key| visit(key));
                let covered = s.exceptions.iter().any(|x| x.covers(path));
                assert_eq!(s.excepts(path), covered, "policy {p}, {path:?}");
                assert_eq!(s.place(&at, &mut levels, false), path.len(), "{path:?}");
                let len = s.place(&at, &mut stopped, true);
                let read = len == 0 || stopped.reads(len - 1);
                let want = path.is_empty() || s.reads_name(path);
                assert_eq!(read, want, "stopped, policy {p}, round {round}, {path:?}");
                let mut entered = ScopeLevels::default();
                s.own_levels(&mut entered);
                for (i, key) in path.iter().enumerate() {
                    let want = s.reads_name(&path[..=i]);
                    let at = format!("policy {p}, round {round}, {path:?} to {i}");
                    assert_eq!(levels.reads(i), want, "{at}");
                    assert_eq!(s.enter(&mut entered, key), want, "entered, {at}");
                }
            }
        }
    }
}

/// A scope or an exception holds a key as written alone, not the same name in another normal form.
#[test]
fn a_scope_and_an_exception_take_a_key_as_it_is_written() {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let (exact, other) = ("caf\u{e9}", "cafe\u{301}");
    let only = rules.policy().only_fields([exact]).build().unwrap();
    let except = rules.policy().except_fields([exact]).build().unwrap();
    let record = |a: &str, b: &str| format!(r#"{{"{exact}":"{a}","{other}":"{b}"}}"#);
    let (mail, token) = ("a@example.com", "[EMAIL_REDACTED]");
    for (s, want) in [(only, record(token, mail)), (except, record(mail, token))] {
        let out = s.scrub_json(record(mail, mail).as_bytes()).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), want);
    }
}

#[test]
fn a_scrubber_is_shared_across_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Scrubber>();
}

#[cfg(feature = "scrub-json")]
#[test]
fn scrub_value_walks_a_record_with_its_key_paths() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "tok"
        regex = '''tok_[a-z0-9]{6}'''
        "#,
    )
    .unwrap();
    let s = ScrubRules::new(&config)
        .and_then(|rules| {
            rules
                .policy()
                .except_fields(["event_data.SubjectPassword"])
                .build()
        })
        .unwrap();
    let mut scratch = s.scratch();
    let mut report = s.report();
    let mut record = serde_json::json!({
        "message": "login tok_abc123 from alice@example.com",
        "user": { "password": "hunter2", "pin": 1234, "admin": true },
        "passwords": ["a", "b"],
        "event_data": { "TokenElevationType": "%%1936", "SubjectPassword": "-" },
        "ts": 1_764_116_553_123_u64,
        "card": 4_111_111_111_111_111_u64,
        "pan": "4111111111111111",
        "ccNum": "4111111111111111",
        "id": 4_111_111_111_111_111_u64,
        "count": 7,
        "none": null
    });
    assert!(s.scrub_value_with(&mut record, &mut scratch, &mut report));
    assert_eq!(
        record,
        serde_json::json!({
            "message": "login [TOK_REDACTED] from [EMAIL_REDACTED]",
            "user": {
                "password": "[CREDENTIAL_FIELD_REDACTED]",
                "pin": "[CREDENTIAL_FIELD_REDACTED]",
                "admin": true
            },
            // A container under a credential name goes whole.
            "passwords": "[CREDENTIAL_FIELD_REDACTED]",
            "event_data": { "TokenElevationType": "%%1936", "SubjectPassword": "-" },
            // A number keeps its type unless its key anchors a PII check,
            // and a key anchors a check for a string as a word before it does.
            "ts": 1_764_116_553_123_u64,
            "card": "[CREDIT_CARD_REDACTED]",
            "pan": "[CREDIT_CARD_REDACTED]",
            "ccNum": "[CREDIT_CARD_REDACTED]",
            "id": 4_111_111_111_111_111_u64,
            "count": 7,
            "none": null
        })
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 3);
    assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 1);
    assert_eq!(report.count("email", FindKind::Redacted), 1);
    assert_eq!(report.count("credit-card", FindKind::Redacted), 3);

    report.clear();
    let mut clean = serde_json::json!({ "n": 1, "s": "nothing here" });
    assert!(!s.scrub_value_with(&mut clean, &mut scratch, &mut report));
    assert!(report.is_empty());
}

/// What a rule's regex reduces to once its capture groups and the boundary
/// assertions around it are set aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RegexKind {
    /// Literal prefixes, then character-class runs.
    PrefixRun,
    /// A key name, an assignment operator, then the value.
    KeyValue,
    /// Anything else.
    Other,
}

fn regex_kind(re: &str) -> RegexKind {
    use regex_syntax::hir::{Hir, HirKind};
    fn unwrap(h: &Hir) -> &Hir {
        match h.kind() {
            HirKind::Capture(c) => unwrap(&c.sub),
            _ => h,
        }
    }
    fn is_boundary(h: &Hir) -> bool {
        match unwrap(h).kind() {
            HirKind::Look(_) | HirKind::Empty => true,
            HirKind::Alternation(alts) => alts
                .iter()
                .any(|a| matches!(unwrap(a).kind(), HirKind::Look(_))),
            _ => false,
        }
    }
    fn is_literals(h: &Hir) -> bool {
        match unwrap(h).kind() {
            HirKind::Literal(_) => true,
            HirKind::Alternation(alts) => alts.iter().all(is_literals),
            HirKind::Concat(parts) => parts.iter().all(|p| {
                is_literals(p) || matches!(unwrap(p).kind(), HirKind::Class(c) if class_len(c) <= 2)
            }),
            HirKind::Class(c) => class_len(c) <= 2,
            _ => false,
        }
    }
    fn class_len(c: &regex_syntax::hir::Class) -> usize {
        match c {
            regex_syntax::hir::Class::Bytes(b) => b
                .ranges()
                .iter()
                .map(|r| usize::from(r.end() - r.start()) + 1)
                .sum(),
            regex_syntax::hir::Class::Unicode(u) => u
                .ranges()
                .iter()
                .map(regex_syntax::hir::ClassUnicodeRange::len)
                .sum(),
        }
    }
    fn is_run(h: &Hir) -> bool {
        match unwrap(h).kind() {
            HirKind::Repetition(r) => matches!(unwrap(&r.sub).kind(), HirKind::Class(_)),
            HirKind::Class(_) => true,
            HirKind::Concat(parts) => parts.iter().all(is_run),
            _ => false,
        }
    }
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(&super::rule::from_re2(re))
    else {
        return RegexKind::Other;
    };
    let parts: Vec<&Hir> = match unwrap(&hir).kind() {
        HirKind::Concat(parts) => parts.iter().collect(),
        _ => vec![unwrap(&hir)],
    };
    let core: Vec<&Hir> = parts.into_iter().filter(|p| !is_boundary(p)).collect();
    let flat: Vec<&Hir> = core
        .iter()
        .flat_map(|p| match unwrap(p).kind() {
            HirKind::Concat(inner) => inner.iter().collect::<Vec<_>>(),
            _ => vec![*p],
        })
        .collect();
    let lazy_prefix = flat.first().is_some_and(
        |p| matches!(unwrap(p).kind(), HirKind::Repetition(r) if !r.greedy && r.min == 0),
    );
    if lazy_prefix {
        return RegexKind::KeyValue;
    }
    match flat.split_first() {
        Some((head, rest))
            if is_literals(head) && !rest.is_empty() && rest.iter().all(|p| is_run(p)) =>
        {
            RegexKind::PrefixRun
        }
        _ => RegexKind::Other,
    }
}

/// Prints how the default rules split by [`RegexKind`], the counts behind lowering
/// them.
#[test]
#[ignore = "a report, run by hand"]
fn by_hand_rule_kind_histogram() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let mut counts = BTreeMap::new();
    let mut other = Vec::new();
    for r in config.rules.iter().filter(|r| r.path.is_none()) {
        let Some(re) = r.regex.as_deref() else {
            continue;
        };
        let s = regex_kind(re);
        *counts.entry(s).or_insert(0) += 1;
        if s == RegexKind::Other {
            other.push(format!("{}: {re}", r.id));
        }
    }
    eprintln!("{counts:?}");
    for o in other.iter().take(40) {
        eprintln!("  {o}");
    }
}

#[test]
fn the_text_layer_masks_credential_pairs_in_free_text() {
    let config = RuleConfig::default();
    let all = Scrubber::new(&config).unwrap();
    let (out, report) = scrub(
        &all,
        "connect password=hunter2 to db, Authorization: Bearer abc.def",
    );
    assert_eq!(
        out.as_deref(),
        Some(
            "connect password=[CREDENTIAL_FIELD_REDACTED] to db, Authorization: [CREDENTIAL_FIELD_REDACTED]"
        )
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 2);
    assert!(report.entries().all(|e| e.layer == Layer::Text));

    let (out, report) = scrub(&all, "Illegal header value b'hunter2 '");
    assert_eq!(
        out.as_deref(),
        Some("Illegal header value b'[CREDENTIAL_FIELD_REDACTED]'")
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);

    let off = ScrubRules::builder()
        .layers(Layers::SECRET.with(Layers::FIELD).with(Layers::PII))
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    assert_eq!(scrub(&off, "password=hunter2").0, None);
}

#[test]
fn a_value_runs_on_through_invalid_utf8() {
    const TOKEN: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let text_only = ScrubRules::builder()
        .layers(Layers::TEXT)
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let run = |s: &Scrubber, text: &[u8]| {
        let mut scratch = s.scratch();
        let mut report = s.report();
        let out = s.scrub_text_with(text, &mut scratch, &mut report);
        (out, report)
    };
    let cases: &[(&[u8], Option<&[u8]>)] = &[
        (
            b"password=\xed\xa0\x80hunter2",
            Some(b"password=[CREDENTIAL_FIELD_REDACTED]"),
        ),
        (
            b"password=hun\xffter2 next",
            Some(b"password=[CREDENTIAL_FIELD_REDACTED] next"),
        ),
        (
            b"token: \xc0\x80abc",
            Some(b"token: [CREDENTIAL_FIELD_REDACTED]"),
        ),
        (
            b"{\"secret\": \"x\xed\xb3\xbfy\"}",
            Some(b"{\"secret\": \"[CREDENTIAL_FIELD_REDACTED]\"}"),
        ),
        // Bytes outside the value come back as they went in.
        (
            b"\xffpassword=hunter2",
            Some(b"\xffpassword=[CREDENTIAL_FIELD_REDACTED]"),
        ),
        (
            b"\xed\xa0\x80 password=x \xe2\x82",
            Some(b"\xed\xa0\x80 password=[CREDENTIAL_FIELD_REDACTED] \xe2\x82"),
        ),
        (
            b"https://u:p\xffw@db/app",
            Some(b"https://u:[CREDENTIAL_FIELD_REDACTED]@db/app"),
        ),
        (b"plain \xff text", None),
        (b"\xed\xa0\x80", None),
    ];
    for (text, want) in cases {
        let (out, report) = run(&text_only, text);
        assert_eq!(out.as_deref(), *want, "{:?}", String::from_utf8_lossy(text));
        assert_eq!(report.changed(), want.is_some());
    }

    // An invalid sequence anywhere in a value leaves none of the value.
    let invalid: [&[u8]; 4] = [b"\xff", b"\xed\xa0\x80", b"\xed\xbf\xbf", b"\xe2\x82"];
    for value in ["hunter2", "s3cr3tvalue9"] {
        for bad in invalid {
            for at in 0..=value.len() {
                let mut text = b"password=".to_vec();
                text.extend_from_slice(&value.as_bytes()[..at]);
                text.extend_from_slice(bad);
                text.extend_from_slice(&value.as_bytes()[at..]);
                let (out, _) = run(&text_only, &text);
                assert_eq!(
                    out,
                    Some(format!("password={TOKEN}").into_bytes()),
                    "{text:?}"
                );
            }
        }
    }

    // Every layer, and valid text keeps its bytes as before.
    let all = Scrubber::new(&RuleConfig::default()).unwrap();
    let (out, _) = run(&all, b"user=bob password=\xed\xa0\x80hunter2 ok");
    assert_eq!(
        out.as_deref(),
        Some(&b"user=bob password=[CREDENTIAL_FIELD_REDACTED] ok"[..])
    );
    let (out, _) = run(&all, "caf\u{e9} password=x".as_bytes());
    assert_eq!(
        out.as_deref(),
        Some("caf\u{e9} password=[CREDENTIAL_FIELD_REDACTED]".as_bytes())
    );

    // A pair after a junk `=>` still masks.
    let bundled = Scrubber::bundled().unwrap();
    let wrong: Vec<String> = [
        &b"\x89\x07i=> db_password => hunter2Zx9q "[..],
        b"\xff=> passwd => hunter2Zx9q \xff=\x90",
    ]
    .into_iter()
    .flat_map(|text| [(&text_only, text), (&bundled, text)])
    .filter_map(|(s, text)| {
        let out = run(s, text).0.unwrap_or_else(|| text.to_vec());
        out.windows(11)
            .any(|w| w == b"hunter2Zx9q")
            .then(|| String::from_utf8_lossy(&out).into_owned())
    })
    .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_token_already_in_the_text_never_breaks_the_count() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    for text in [
        "password=[CREDENTIAL_FIELD_REDACTED][CREDENTIAL_FIELD_REDACTED]",
        "password=x[CREDENTIAL_FIELD_REDACTED]",
    ] {
        let (out, report) = scrub(&s, text);
        assert_eq!(report.changed(), out.is_some(), "{text}");
        if out.is_some() {
            assert!(report.count(FIELD_RULE, FindKind::Redacted) >= 1, "{text}");
        }
    }
    // Two layers report the rule, and their counts add up to no more than a `u32` holds.
    let mut report = s.report();
    let field = s.compiled().rules.len();
    report.add_n(field, FindKind::Redacted, usize::MAX);
    report.add_n(field + 1, FindKind::Redacted, 1);
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), u32::MAX);
}

/// A line a scrub wrote reads again as it was written, the token followed by
/// two spaces, or by punctuation up to a space or the next pair, included,
/// so a second pass says `None`. A token that punctuation and more run on
/// past is masked with the rest of that value.
#[test]
fn a_scrubbed_line_scrubbed_again_is_unchanged() {
    const T: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = Scrubber::bundled().unwrap();
    let mut wrong = Vec::new();
    for (text, want) in [
        (
            format!("--header='Authorization: {T}  http://host/x -O /dev/null"),
            None,
        ),
        (
            format!("--header=\"Authorization: {T}  http://host/x\" -O /dev/null"),
            None,
        ),
        (format!("SessionID={T}++\\\",LocalIP=10.0.0.1 next"), None),
        (format!("auth: {T}: unknown user"), None),
        (format!("token={T}++ password={T}: x"), None),
        (
            format!("token={T}++x password={T}:x y"),
            Some(format!("token={T} password={T} y")),
        ),
    ] {
        let (out, _) = scrub(&s, &text);
        if out != want {
            wrong.push(format!("{text} -> {out:?}"));
        }
    }
    let raw = [
        "SessionID=abc123++\\\",LocalIP=10.0.0.1 next",
        "auth: abc123: unknown user",
        "auth: \"abc123\": unknown user",
        "--header='Authorization: Basic abc123' http://host/x -O /dev/null",
        "--header='Authorization: abc123  http://host/x -O /dev/null",
        "token=abc123++ password=abc123: x",
    ];
    for text in raw {
        let once = text_scrubbed(&s, text);
        let twice = text_scrubbed(&s, &once);
        if twice != once {
            wrong.push(format!("{text}: {once} -> {twice}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Reading on inside a match left in place costs at most a fixed number of
/// bytes searched a byte of text, however the left matches nest, counted at
/// 1K, 10K and 100K bytes, not timed.
#[test]
fn reads_inside_left_matches_search_a_bounded_number_of_bytes() {
    let s = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Built at run time, so the repo holds no literal that looks like a key.
    let value = ["Zq8Lm3", "Np7Rt2Vw5Yb1Cd4Fg"].concat();
    let units = [
        "api_hash=".to_owned(),
        format!("author_token={value} "),
        "token_note=api_hash=".to_owned(),
        format!("key={value}aaaaaa "),
    ];
    for unit in &units {
        let mut per_byte = Vec::new();
        for n in [1_000, 10_000, 100_000] {
            let text = unit.repeat(n / unit.len() + 1);
            rule::SEARCHED.with(|c| c.set(0));
            let _ = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            let searched = rule::SEARCHED.with(std::cell::Cell::get);
            per_byte.push(searched / text.len());
        }
        eprintln!("bytes searched a text byte at 1K, 10K, 100K for {unit:?}: {per_byte:?}");
        let most = *per_byte.iter().max().unwrap();
        assert!(
            most <= 64 && per_byte[2] <= 2 * per_byte[0] + 4,
            "{unit:?}: {per_byte:?}"
        );
    }
}

/// m finds of the generic rule, left as low-entropy, allowlisted or a digest,
/// or left beside one masked, each get their own outcome and cost a fixed
/// number of bytes searched and of bytes the digest test reads around each at
/// 1K and 10K of them, and the call's time grows as m does, not as its square.
#[test]
fn left_finds_cost_a_fixed_amount_each() {
    use std::time::{Duration, Instant};
    let s = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Built at run time, so the repo holds no literal that looks like a key.
    // Every unit repeats one value, so the same rules run at every m.
    let value = ["Zq8Lm3", "Np7Rt2Vw5Y"].concat();
    let digest = format!("{:032x}", 0x5f2b_8e91_c47d_03a6_e8b1_f94c_2d7a_6e30_u128);
    let kinds = [
        FindKind::LowEntropy,
        FindKind::AllowlistedValue,
        FindKind::LogFp,
        FindKind::Redacted,
    ];
    // Each unit, the outcomes its finds get once a unit, and whether it is
    // the digest the text keeps.
    let units = [
        (
            "key=aaaaaaaaaaaaaaaa ".to_owned(),
            &[FindKind::LowEntropy][..],
            false,
        ),
        (
            format!("author_token={value} "),
            &[FindKind::AllowlistedValue],
            false,
        ),
        (format!("key_hash={digest} "), &[FindKind::LogFp], true),
        (
            format!("key=aaaaaaaaaaaaaaaa token={digest} "),
            &[FindKind::LowEntropy, FindKind::Redacted],
            false,
        ),
    ];
    for (u, (unit, outcomes, kept)) in units.iter().enumerate() {
        let (mut each, mut took) = (Vec::new(), Vec::new());
        for m in [1_000_u32, 10_000] {
            let text = unit.repeat(usize::try_from(m).unwrap());
            let mut best = Duration::MAX;
            let mut out = None;
            for _ in 0..3 {
                report.clear();
                rule::SEARCHED.with(|c| c.set(0));
                logfp::KEY_BYTES.with(|c| c.set(0));
                let start = Instant::now();
                out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
                best = best.min(start.elapsed());
            }
            let counts = kinds.map(|k| report.count("generic-api-key", k));
            let want = kinds.map(|k| if outcomes.contains(&k) { m } else { 0 });
            assert_eq!(counts, want, "unit {u} at {m}: {kinds:?}");
            let m = usize::try_from(m).unwrap();
            let searched = rule::SEARCHED.with(std::cell::Cell::get);
            let keys = logfp::KEY_BYTES.with(std::cell::Cell::get);
            if *kept {
                assert!(keys > 0, "unit {u}: the digest test ran");
                assert!(out.is_none(), "unit {u}: every digest kept");
            }
            each.push((searched / m, keys / m));
            took.push(best);
        }
        eprintln!(
            "unit {u}: bytes searched and digest bytes a find {each:?}, time {took:?} at 1K and 10K"
        );
        assert!(each[1].0 <= each[0].0 + 2, "unit {u}: {each:?}");
        assert!(each[1].1 <= each[0].1 + 2, "unit {u}: {each:?}");
        assert!(took[1] < took[0] * 40, "unit {u}: {took:?}");
    }
}

/// The overlap filter takes a fixed number of steps a read, however many
/// masked spans its rule has, and drops only a left read that a masked read
/// of its own rule covers.
#[test]
fn the_overlap_filter_steps_a_fixed_amount_a_read() {
    let m = 10_000;
    let mut reads = Vec::new();
    for i in 0..m {
        let at = 10 * i;
        reads.push((0, at..at + 4, Verdict::Masked));
        reads.push((0, at + 2..at + 3, Verdict::Low));
        reads.push((0, at + 6..at + 8, Verdict::Digest));
    }
    // A second rule, its cursor back at its own first masked span.
    reads.push((1, 0..100, Verdict::Masked));
    reads.push((1, 0..5, Verdict::Low));
    reads.sort_unstable_by_key(|(rule, span, verdict)| (*rule, span.start, span.end, *verdict));
    OVERLAP_STEPS.with(|n| n.set(0));
    let kept = without_masked_overlaps(&reads);
    let steps = OVERLAP_STEPS.with(std::cell::Cell::get);
    assert_eq!(kept.len(), 2 * m + 1);
    assert_eq!(kept.iter().filter(|r| r.2 == Verdict::Low).count(), 0);
    let n = reads.len();
    assert!(steps <= 2 * n, "{steps} steps for {n} reads");
}

/// A match left in place hides no overlapping match that starts before its
/// secret: here the allowlisted `ab-...:benign...` holds `-SECRET...`.
#[test]
fn a_left_match_hides_no_match_starting_before_its_secret() {
    let config = RuleConfig::from_toml(
        "[[rules]]\nid = \"t\"\nregex = '''\\w+-\\w+:(\\w{8,})|-(\\w{8,})'''\n\
         [[rules.allowlists]]\nstopwords = [\"benign\"]\n",
    )
    .unwrap();
    let s = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (out, _) = scrub(&s, "ab-SECRETVALUE9:benignAAAAA");
    assert_eq!(out.as_deref(), Some("ab-[T_REDACTED]:benignAAAAA"));
}

/// A rule's keyword in the name lets it read a value that holds none of its
/// keywords, under a short name and under a long one cut to the word of a
/// later keyword. The rows are the bundled rules whose match can hold none of
/// their keywords, `airtable`'s match unable to run from the name into the
/// value.
#[test]
fn a_keyword_in_the_name_lets_a_rule_read_the_value() {
    let s = Scrubber::bundled().unwrap();
    let c = s.compiled();
    let rule = |id: &str| c.meta.iter().position(|m| &*m.id == id).unwrap();
    let airtable = rule("airtable-personnal-access-token");
    assert!(!c.crosses[airtable] && c.rules[airtable].starts.is_none());
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Built at run time, so the repo holds no literal that looks like a key.
    let hex = b"0123456789ABCDEF";
    let long: String = (0..164)
        .map(|i| char::from(hex[(i * 7 + 3) % 16]))
        .collect();
    let rows = [
        (
            "airtable-personnal-access-token",
            "airtable",
            format!(
                "pat{}.{:032x}{:032x}",
                "Q7m2Xc9Lb4Rz8W",
                0x5f2b_8e91_c47d_03a6_e8b1_f94c_2d7a_6e3d_u128,
                0xc4e9_7b2f_a1d8_5e6c_9f3a_b7e2_d4c1_8a5f_u128
            ),
        ),
        (
            "facebook-access-token",
            "facebook",
            format!(
                "314159265358979|{:032x}",
                0x7c3e_91a4_d25f_08b6_e1c9_4f3a_2d7b_5e08_u128
            ),
        ),
        (
            "slack-config-access-token",
            "xoxe.xoxb-",
            format!("xoxe-xoxb-1-{long}"),
        ),
    ];
    // More than 24 bytes past `linkedin`, the name is cut to that word.
    let tail = "z".repeat(30);
    let mut wrong = Vec::new();
    for (id, keyword, token) in &rows {
        rule(id);
        let holds = |out: Option<Vec<u8>>| {
            out.is_none_or(|o| String::from_utf8_lossy(&o).contains(token.as_str()))
        };
        let neutral = s.scrub_field_with(&["note"], token.as_bytes(), &mut scratch, &mut report);
        assert!(holds(neutral), "{id}: the value alone holds no keyword");
        let api = format!("{keyword}_api");
        let cut = format!("{keyword}_linkedin_{tail}");
        for path in [
            &[*keyword][..],
            &["config", *keyword],
            &[api.as_str()],
            &[cut.as_str()],
        ] {
            let out = s.scrub_field_with(path, token.as_bytes(), &mut scratch, &mut report);
            if holds(out) {
                wrong.push(format!("{id} {path:?}"));
            }
        }
        for flag in [format!("--{keyword}"), format!("--{cut}")] {
            let out =
                s.scrub_argument_with(Some(&flag), token.as_bytes(), &mut scratch, &mut report);
            if holds(out) {
                wrong.push(format!("{id} {flag}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn adversarial_lines_scan_in_linear_time() {
    use std::time::{Duration, Instant};
    let s = Scrubber::bundled().unwrap();
    // The best of nine, so a stall has to hold every run to set the time.
    let best = |line: &str| {
        (0..9)
            .map(|_| {
                let started = Instant::now();
                let _ = scrub(&s, line);
                started.elapsed()
            })
            .min()
            .unwrap_or(Duration::ZERO)
    };
    // Built at run time, so the repo holds no literal that looks like a key.
    let dense = ["key=", "Ab3dE5", "fG7hQ9 "].concat();
    for (unit, tail, n) in [
        ("a.", "@", 4096),
        ("a%2B", "%40", 2048),
        (dense.as_str(), "", 256),
    ] {
        // Four sizes, each double the last. Linear work doubles its time and
        // quadratic work quadruples it, so a doubling over 3x is the quadratic
        // signal. Only a run where every doubling is over 3x fails.
        let times: Vec<Duration> = (0..4u32)
            .map(|k| best(&(unit.repeat(n << k) + tail)))
            .collect();
        let quadratic = times.windows(2).all(|w| w[1] > w[0] * 3);
        assert!(
            !quadratic,
            "{unit}: {times:?} for {n} doubling to {} repeats",
            n << 3
        );
    }
}

#[test]
fn debug_output_never_holds_the_text() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let mut scratch = s.scratch();
    let mut report = s.report();
    let _ = s.scrub_text_with(
        b"password=HunterTwoSecretValue99",
        &mut scratch,
        &mut report,
    );
    let shown = format!("{scratch:?}");
    assert!(!shown.to_lowercase().contains("huntertwo"), "{shown}");
}

#[test]
fn malformed_field_paths_are_refused() {
    let bad = ["*", "", "a.*.b", "x..y", ".*", "a.b*"];
    let strict = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&RuleConfig::default())
        .and_then(|rules| {
            rules
                .policy()
                .except_fields(["audit.*"])
                .except_fields(bad)
                .build()
        });
    assert!(matches!(
        strict,
        Err(ScrubError::Skipped {
            reason: SkipReason::BadFieldPath,
            ..
        })
    ));
    // A policy starts from its rules' strictness, and its own wins.
    let relaxed = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&RuleConfig::default())
        .unwrap()
        .policy()
        .strictness(Strictness::Lenient)
        .except_fields(bad)
        .build()
        .unwrap();
    assert_eq!(relaxed.skipped().len(), bad.len());
    let lenient = lenient(&RuleConfig::default())
        .policy()
        .except_fields(["audit.*"])
        .except_fields(bad)
        .build()
        .unwrap();
    assert_eq!(lenient.skipped().len(), bad.len());
    let mut scratch = lenient.scratch();
    let mut report = lenient.report();
    assert!(
        lenient
            .scrub_field_with(&["db", "password"], b"x", &mut scratch, &mut report)
            .is_some()
    );
    assert!(
        lenient
            .scrub_field_with(&["audit", "password"], b"x", &mut scratch, &mut report)
            .is_none()
    );
}

#[test]
fn an_excepted_field_counts_its_text_pairs() {
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().except_fields(["msg"]).build())
        .unwrap();
    let mut scratch = s.scratch();
    let mut report = s.report();
    let out = s.scrub_field_with(&["msg"], b"password=hunter2xyz", &mut scratch, &mut report);
    assert_eq!(out, None);
    assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 1);
}

#[test]
fn a_report_from_another_scrubber_is_replaced() {
    let a = Scrubber::new(&RuleConfig::default()).unwrap();
    let b = Scrubber::bundled().unwrap();
    let mut scratch = b.scratch();
    let mut foreign = a.report();
    let out = b.scrub_text_with(b"password=hunter2", &mut scratch, &mut foreign);
    assert!(out.is_some());
    assert_eq!(foreign.count(FIELD_RULE, FindKind::Redacted), 1);
}

#[test]
fn a_secret_never_splits_a_character() {
    let s = one_rule(
        r#"
        [[rules]]
        id = "t"
        regex = '''k=(\S{3})'''
        "#,
    );
    let (out, _) = scrub(&s, "k=ab\u{20ac}x");
    assert_eq!(out.as_deref(), Some("k=[T_REDACTED]x"));
}

#[cfg(feature = "scrub-json")]
#[test]
fn deep_json_and_name_value_pairs() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let mut scratch = s.scratch();
    let mut report = s.report();
    let mut deep = serde_json::json!("password=hunter2");
    for _ in 0..10_000 {
        deep = serde_json::Value::Array(vec![deep]);
    }
    assert!(s.scrub_value_with(&mut deep, &mut scratch, &mut report));
    // Dropping a 10,000-deep Value recurses in serde_json, so flatten it first.
    while let serde_json::Value::Array(mut v) = deep {
        deep = v.pop().unwrap_or_default();
    }

    let mut pairs = serde_json::json!({
        "headers": [["Authorization", "Basic dXNlcjpwYXNz"], ["Accept", "json"]],
        "list": ["password", "hunter2"]
    });
    assert!(s.scrub_value_with(&mut pairs, &mut scratch, &mut report));
    assert_eq!(
        pairs,
        serde_json::json!({
            "headers": [["Authorization", "[CREDENTIAL_FIELD_REDACTED]"], ["Accept", "[CREDENTIAL_FIELD_REDACTED]"]],
            "list": ["password", "hunter2"]
        })
    );
}

#[test]
fn a_marker_on_an_earlier_line_never_reaches_a_later_match() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "t"
        regex = '''tok_a\ntok_b|tok_c'''
        "#,
    )
    .unwrap();
    let s = ScrubRules::new(&config)
        .and_then(|rules| rules.policy().allow_marker(AllowMarker::Honour).build())
        .unwrap();
    // The first match spans both lines and its first holds the marker. The
    // second sits on the last line alone, which has none.
    assert_eq!(secrets(&s, "gitleaks:allow tok_a\ntok_b tok_c"), ["tok_c"]);
}

/// A config's global allowlist is for its secret rules: a PII match is spared
/// only by the policy's own allowlists.
#[test]
fn only_the_policys_allowlist_spares_a_pii_match() {
    let config = RuleConfig::from_toml(
        r"
        [allowlist]
        regexes = ['''@example\.com$''']
        ",
    )
    .unwrap();
    let rules = ScrubRules::builder()
        .layers(Layers::PII)
        .build(&config)
        .unwrap();
    let text = "from a@example.com to b@corp.io";
    let (out, report) = scrub(&rules.policy().build().unwrap(), text);
    assert_eq!(
        out.as_deref(),
        Some("from [EMAIL_REDACTED] to [EMAIL_REDACTED]")
    );
    assert_eq!(report.count("email", FindKind::AllowlistedValue), 0);
    let example = AllowlistConfig {
        regexes: vec![r"@example\.com$".to_owned()],
        ..AllowlistConfig::default()
    };
    for s in [
        rules.policy().allow(example.clone()).build().unwrap(),
        rules
            .policy()
            .allow_rules(["email"], example)
            .build()
            .unwrap(),
    ] {
        let (out, report) = scrub(&s, text);
        assert_eq!(
            out.as_deref(),
            Some("from a@example.com to [EMAIL_REDACTED]")
        );
        assert_eq!(report.count("email", FindKind::AllowlistedValue), 1);
    }
}

/// The bundled global allowlist spares `true`, `false` and `null` alone, not
/// a value starting `true`, holding `false` or ending `null` (gitleaks #2293).
#[test]
fn the_bundled_global_allowlist_spares_only_the_words() {
    let s = Scrubber::bundled().unwrap();
    // Built here so no key-like literal sits in source.
    let key = format!("key {}{}", "AKIA", "Z7Q2MXFALSEL6PWN");
    for text in [
        "trueman.bob@example.com",
        "contact: truelove@example.org",
        "falsetto.jane@example.com",
        &key,
    ] {
        let (out, report) = scrub(&s, text);
        let out = out.unwrap_or_default();
        assert!(out.contains("_REDACTED]"), "{text}: {out}");
        let lower = out.to_lowercase();
        assert!(!lower.contains("true") && !lower.contains("false"), "{out}");
        assert!(
            report
                .entries()
                .all(|e| e.kind != FindKind::AllowlistedValue),
            "{text}"
        );
    }
}

#[test]
fn a_rule_is_left_out_by_id_in_any_layer() {
    let text = "mail a@corp.io password=hunter2 card 4111 1111 1111 1111";
    let all = Scrubber::new(&RuleConfig::default()).unwrap();
    let (out, _) = scrub(&all, text);
    assert_eq!(
        out.as_deref(),
        Some(
            "mail [EMAIL_REDACTED] password=[CREDENTIAL_FIELD_REDACTED] card [CREDIT_CARD_REDACTED]"
        )
    );
    let no_email = ScrubRules::builder()
        .without_rules(["email"])
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let (out, report) = scrub(&no_email, text);
    assert_eq!(
        out.as_deref(),
        Some("mail a@corp.io password=[CREDENTIAL_FIELD_REDACTED] card [CREDIT_CARD_REDACTED]")
    );
    assert!(report.entries().all(|e| e.rule != "email"));
    let no_field = ScrubRules::builder()
        .without_rules([FIELD_RULE])
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    assert_eq!(
        scrub(&no_field, text).0.as_deref(),
        Some("mail [EMAIL_REDACTED] password=hunter2 card [CREDIT_CARD_REDACTED]")
    );
}

/// The shipped config's ids, every PII check's (a region's included) and
/// `FIELD_RULE` go in every list.
#[test]
fn every_known_id_is_accepted_by_each_list() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let known: Vec<RuleId> = known_rules(&config).collect();
    let secret: Vec<&str> = known
        .iter()
        .filter(|r| r.layer == Layer::Secret)
        .map(|r| r.id)
        .collect();
    assert_eq!(secret.len(), 222);
    assert_eq!(known.len(), secret.len() + super::pii::ROWS.len() + 2);
    assert!(known.iter().any(|r| r.id == "au-tfn"));
    assert!(known.contains(&RuleId {
        id: FIELD_RULE,
        layer: Layer::Field
    }));
    assert!(known.contains(&RuleId {
        id: FIELD_RULE,
        layer: Layer::Text
    }));
    let ids: Vec<&str> = known.iter().map(|r| r.id).collect();
    // The field rule takes no allowlist, so `allow_rules` doesn't take it.
    let allowed: Vec<&str> = ids.iter().copied().filter(|&id| id != FIELD_RULE).collect();
    ScrubRules::builder()
        .without_rules(ids.clone())
        .build(&config)
        .and_then(|rules| {
            rules
                .policy()
                .observe_rules(ids.clone())
                .allow_rules(allowed, AllowlistConfig::default())
                .build()
        })
        .unwrap();
    let field_allow = ScrubRules::builder()
        .layers(Layers::FIELD)
        .build(&config)
        .and_then(|rules| {
            rules
                .policy()
                .allow_rules([FIELD_RULE], AllowlistConfig::default())
                .build()
        });
    assert!(matches!(field_allow, Err(ScrubError::FieldRuleAllowlist)));

    // The 5 path-gated rules are in the config, so `only_rules` takes them.
    let only = ScrubRules::builder()
        .only_rules(secret)
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    assert_eq!(only.len(), 217 + PII_RULES.len() + 2);

    // A rule the layers or `keep` leave out is still known.
    let by_layer = ScrubRules::builder()
        .layers(Layers::PII)
        .without_rules(["github-pat"])
        .only_rules(["gcp-api-key"])
        .build(&config)
        .and_then(|rules| {
            rules
                .policy()
                .observe_rules(["github-pat", FIELD_RULE])
                .build()
        })
        .unwrap();
    assert!(by_layer.rules().all(|r| r.layer == Layer::Pii));
    let by_keep = ScrubRules::builder()
        .keep(|_| false)
        .build(&config)
        .and_then(|rules| rules.policy().observe_rules(["github-pat"]).build())
        .unwrap();
    assert!(by_keep.rules().all(|r| r.layer != Layer::Secret));
}

#[test]
fn an_unknown_id_is_named_with_its_list() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let unknown = |list, id: &str| UnknownRule {
        list,
        id: id.to_owned(),
    };
    let named = |err: &ScrubError| match err {
        ScrubError::UnknownRules { unknown } => unknown.clone(),
        other => panic!("expected UnknownRules: {other:?}"),
    };
    let err = ScrubRules::builder()
        .only_rules(["github-pat", "github-pta", "email"])
        .without_rules(["credit-cards", "gcp-api-key"])
        .build(&config)
        .unwrap_err();
    let want = vec![
        unknown(RuleList::Only, "github-pta"),
        unknown(RuleList::Only, "email"),
        unknown(RuleList::Without, "credit-cards"),
    ];
    assert_eq!(named(&err), want);
    assert_eq!(
        err.to_string(),
        "scrub: unknown rule ids: only_rules names \"github-pta\", only_rules names \"email\", \
         without_rules names \"credit-cards\""
    );
    let err = ScrubRules::new(&config)
        .unwrap()
        .policy()
        .allow_rules(["iban", "iban-x"], AllowlistConfig::default())
        .observe_rules(["credential_field", FIELD_RULE, "github-pat", "github-pta"])
        .build()
        .unwrap_err();
    let want = vec![
        unknown(RuleList::Allow, "iban-x"),
        unknown(RuleList::Observe, "credential_field"),
        unknown(RuleList::Observe, "github-pta"),
    ];
    assert_eq!(named(&err), want);
    assert_eq!(
        err.to_string(),
        "scrub: unknown rule ids: allow_rules names \"iban-x\", \
         observe_rules names \"credential_field\", observe_rules names \"github-pta\""
    );

    // A repeated id is named once, and the check runs before a strict skip.
    let err = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .without_rules(["github-pta", "github-pta"])
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "scrub: unknown rule ids: without_rules names \"github-pta\""
    );

    // An id is checked against the config it builds from.
    let email_only = RuleConfig::from_toml(EMAIL).unwrap();
    assert!(
        ScrubRules::builder()
            .only_rules(["email"])
            .build(&email_only)
            .and_then(|rules| rules.policy().build())
            .is_ok()
    );
    assert!(
        ScrubRules::builder()
            .only_rules(["github-pat"])
            .build(&email_only)
            .and_then(|rules| rules.policy().build())
            .is_err()
    );
}

#[test]
fn a_scrubber_lists_the_rules_it_runs() {
    let s = Scrubber::bundled().unwrap();
    let config = RuleConfig::bundled().unwrap();
    let known: Vec<RuleId> = known_rules(&config).collect();
    let count = |s: &Scrubber, layer: Layer| s.rules().filter(|r| r.layer == layer).count();
    // gitleaks' 217 and grippo's 6.
    assert_eq!(count(&s, Layer::Secret), 223);
    assert_eq!(count(&s, Layer::Pii), PII_RULES.len());
    assert_eq!((count(&s, Layer::Field), count(&s, Layer::Text)), (1, 1));
    assert!(s.rules().all(|r| known.contains(&r)));
    for skipped in s.skipped() {
        assert!(s.rules().all(|r| r.id != skipped.target.name()));
    }

    let text = "mail a@corp.io password=hunter2 card 4111 1111 1111 1111";
    let (_, report) = scrub(&s, text);
    assert!(!report.is_empty());
    for e in report.entries() {
        let id = RuleId {
            id: e.rule,
            layer: e.layer,
        };
        assert!(s.rules().any(|r| r == id), "{id:?}");
    }

    let trimmed = ScrubRules::builder()
        .without_rules(["email", FIELD_RULE])
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    let ids: Vec<&str> = trimmed.rules().map(|r| r.id).collect();
    let want: Vec<&str> = PII_RULES
        .iter()
        .copied()
        .filter(|&p| p != "email")
        .collect();
    assert_eq!(ids, want);

    let pii = ScrubRules::builder()
        .layers(Layers::PII)
        .build(&config)
        .and_then(|rules| rules.policy().build())
        .unwrap();
    assert!(pii.rules().all(|r| r.layer == Layer::Pii));
    assert_eq!(pii.rules().count(), PII_RULES.len());
}

#[test]
fn an_unknown_id_fails_at_the_level_that_names_it() {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let err = ScrubRules::builder()
        .only_rules(["github-pta"])
        .without_rules(["credit-cards"])
        .build(&config)
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "scrub: unknown rule ids: only_rules names \"github-pta\", without_rules names \"credit-cards\""
    );

    // The policy checks its lists against the config the rules came from.
    let rules = ScrubRules::builder()
        .layers(Layers::PII)
        .build(&config)
        .unwrap();
    let err = rules
        .policy()
        .observe_rules(["email", "github-pta"])
        .allow_rules(["credit-cards"], AllowlistConfig::default())
        .build()
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "scrub: unknown rule ids: allow_rules names \"credit-cards\", observe_rules names \"github-pta\""
    );

    // A rule the rules didn't compile is still a known id.
    rules
        .policy()
        .observe_rules(["github-pat"])
        .allow_rules(["gcp-api-key"], AllowlistConfig::default())
        .build()
        .unwrap();
    let field_allow = rules
        .policy()
        .allow_rules([FIELD_RULE], AllowlistConfig::default())
        .build();
    assert!(matches!(field_allow, Err(ScrubError::FieldRuleAllowlist)));
}

#[test]
fn a_policy_runs_a_subset_of_the_compiled_layers() {
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let text = format!("used ghp_{run} by a@corp.io password=hunter2");
    let rules = ScrubRules::bundled().unwrap();
    let (mut scratch, mut report) = (rules.scratch(), rules.report());
    let secret = "[GITHUB_PAT_REDACTED]";
    let (email, field) = ("[EMAIL_REDACTED]", "[CREDENTIAL_FIELD_REDACTED]");
    let token = format!("ghp_{run}");
    let rows = [
        (
            Layers::ALL,
            format!("used {secret} by {email} password={field}"),
        ),
        (
            Layers::SECRET,
            format!("used {secret} by a@corp.io password=hunter2"),
        ),
        (
            Layers::PII,
            format!("used {token} by {email} password=hunter2"),
        ),
        (
            Layers::FIELD.with(Layers::TEXT),
            format!("used {token} by a@corp.io password={field}"),
        ),
    ];
    for (layers, want) in rows {
        let s = rules.policy().layers(layers).build().unwrap();
        assert_eq!(s.layers(), layers);
        report.clear();
        let got = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(got.as_deref(), Some(want.as_bytes()), "{layers:?}");
        let found = s.find_with(text.as_bytes(), &mut scratch);
        assert_eq!(!found.is_empty(), layers.runs(Layer::Secret), "{layers:?}");
        assert!(s.rules().all(|r| layers.runs(r.layer)), "{layers:?}");
    }

    let secret_only = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&RuleConfig::from_toml(GITLEAKS).unwrap())
        .unwrap();
    assert_eq!(secret_only.layers(), Layers::SECRET);
    let asked = secret_only.policy().layers(Layers::PII).build();
    assert!(matches!(
        asked,
        Err(ScrubError::LayersNotCompiled {
            asked: Layers::PII,
            compiled: Layers::SECRET
        })
    ));
    secret_only.policy().layers(Layers::SECRET).build().unwrap();
}

#[test]
fn one_scratch_and_report_serve_every_policy_over_the_rules() {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let enforce = rules.policy().build().unwrap();
    let observe = rules.policy().observe_all().build().unwrap();
    assert!(Arc::ptr_eq(&enforce.scrub_rules().0, &rules.0));
    assert!(Arc::ptr_eq(&observe.scrub_rules().0, &rules.0));
    let (mut scratch, mut report) = (rules.scratch(), rules.report());
    let text = b"mail a@corp.io";
    let out = enforce.scrub_text_with(text, &mut scratch, &mut report);
    assert_eq!(out.as_deref(), Some(&b"mail [EMAIL_REDACTED]"[..]));
    assert_eq!(
        observe.scrub_text_with(text, &mut scratch, &mut report),
        None
    );
    // One report holds both, so neither policy replaced it.
    assert_eq!(report.count("email", FindKind::Redacted), 1);
    assert_eq!(report.count("email", FindKind::Observed), 1);
    assert_eq!(enforce.report().owner(), report.owner());
    // The rules of another build own a pair of their own.
    let other = ScrubRules::new(&RuleConfig::default()).unwrap();
    assert_ne!(other.report().owner(), report.owner());

    // A pair from other rules is replaced on first use, even by a policy
    // that runs no secret layer.
    let bare = ScrubRules::builder()
        .layers(Layers::FIELD)
        .build(&RuleConfig::default())
        .unwrap();
    let (mut foreign, mut foreign_report) = (bare.scratch(), bare.report());
    let pii_only = rules.policy().layers(Layers::PII).build().unwrap();
    let out = pii_only.scrub_text_with(text, &mut foreign, &mut foreign_report);
    assert_eq!(out.as_deref(), Some(&b"mail [EMAIL_REDACTED]"[..]));
    assert_eq!(foreign_report.count("email", FindKind::Redacted), 1);
}

/// One set of policy options.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools, reason = "one flag a policy option")]
struct Case {
    name: &'static str,
    redaction: Redaction,
    layers: Option<Layers>,
    terms: bool,
    except: &'static [&'static str],
    only: &'static [&'static str],
    allow: bool,
    allow_rules: bool,
    observe: &'static [&'static str],
    honour: bool,
}

/// An AND allowlist with no regex, stopword, path or commit would allow
/// every find, so it fails the build, the caller's and a config rule's alike.
#[test]
fn an_and_allowlist_with_nothing_to_hold_to_fails_the_build() {
    let empty_and = AllowlistConfig {
        condition: Some("AND".to_owned()),
        ..AllowlistConfig::default()
    };
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    assert!(rules.policy().allow(empty_and.clone()).build().is_err());
    assert!(
        rules
            .policy()
            .allow_rules(["email"], empty_and)
            .build()
            .is_err()
    );
    let config = "[[rules]]\nid = \"t\"\nregex = '''tok_[a-z]{6}'''\n\
                  [[rules.allowlists]]\ncondition = \"AND\"\n";
    let config = RuleConfig::from_toml(config).unwrap();
    let strict = ScrubRules::builder()
        .strictness(Strictness::Strict)
        .build(&config);
    assert!(strict.is_err());
    let s = lenient(&config).policy().build().unwrap();
    assert_eq!(scrub(&s, "x tok_abcdef").0, None);
    assert!(s.skipped().iter().any(|k| k.target.name() == "t"));
}

fn global_allow() -> AllowlistConfig {
    AllowlistConfig {
        regexes: vec!["example".to_owned()],
        ..AllowlistConfig::default()
    }
}

fn rule_allow() -> AllowlistConfig {
    AllowlistConfig {
        stopwords: vec!["test".to_owned()],
        ..AllowlistConfig::default()
    }
}

fn hashed() -> Redaction {
    Redaction::Hash(HashKey::new(b"fleet-key-sixteen".to_vec()).unwrap())
}

/// Every policy option on its own, then all of them together.
fn cases() -> Vec<Case> {
    let base = Case::default;
    vec![
        Case {
            name: "default",
            ..base()
        },
        Case {
            name: "observe",
            redaction: Redaction::Observe,
            ..base()
        },
        Case {
            name: "hash",
            redaction: hashed(),
            ..base()
        },
        Case {
            name: "secret layer",
            layers: Some(Layers::SECRET),
            ..base()
        },
        Case {
            name: "pii layer",
            layers: Some(Layers::PII),
            ..base()
        },
        Case {
            name: "field and text",
            layers: Some(Layers::FIELD.with(Layers::TEXT)),
            ..base()
        },
        Case {
            name: "terms",
            terms: true,
            ..base()
        },
        Case {
            name: "except",
            except: &["event.user", "auth.*"],
            ..base()
        },
        Case {
            name: "scope",
            only: &["event"],
            ..base()
        },
        Case {
            name: "allow",
            allow: true,
            ..base()
        },
        Case {
            name: "allow rules",
            allow_rules: true,
            ..base()
        },
        Case {
            name: "observe rules",
            observe: &["email", "credit-card", FIELD_RULE, "github-pat"],
            ..base()
        },
        Case {
            name: "marker",
            honour: true,
            ..base()
        },
        Case {
            name: "all",
            redaction: hashed(),
            layers: Some(Layers::ALL.without(Layers::FIELD)),
            terms: true,
            except: &["event.user"],
            only: &["event", "auth"],
            allow: true,
            allow_rules: true,
            observe: &["email"],
            honour: true,
        },
    ]
}

const RULES_WITH_ALLOWLISTS: [&str; 3] = ["email", "github-pat", "iban"];

/// The case's options on rules compiled for it, its layers among them.
fn own_rules(c: &Case, config: &RuleConfig) -> Scrubber {
    let mut compile = ScrubRules::builder();
    if let Some(layers) = c.layers {
        compile = compile.layers(layers);
    }
    let mut b = compile
        .build(config)
        .unwrap()
        .policy()
        .redaction(c.redaction.clone())
        .except_fields(c.except)
        .only_fields(c.only)
        .observe_rules(c.observe.iter().copied());
    if c.terms {
        b = b.credential_terms(field::CredentialMatcher::new(["tenant"]).unwrap());
    }
    if c.allow {
        b = b.allow(global_allow());
    }
    if c.allow_rules {
        b = b.allow_rules(RULES_WITH_ALLOWLISTS, rule_allow());
    }
    if c.honour {
        b = b.allow_marker(AllowMarker::Honour);
    }
    b.build().unwrap()
}

/// The same options as a policy over rules compiled once with every layer.
fn policy_over(c: &Case, rules: &ScrubRules) -> Scrubber {
    let mut b = rules
        .policy()
        .redaction(c.redaction.clone())
        .except_fields(c.except)
        .only_fields(c.only)
        .observe_rules(c.observe.iter().copied());
    if let Some(layers) = c.layers {
        b = b.layers(layers);
    }
    if c.terms {
        b = b.credential_terms(field::CredentialMatcher::new(["tenant"]).unwrap());
    }
    if c.allow {
        b = b.allow(global_allow());
    }
    if c.allow_rules {
        b = b.allow_rules(RULES_WITH_ALLOWLISTS, rule_allow());
    }
    if c.honour {
        b = b.allow_marker(AllowMarker::Honour);
    }
    b.build().unwrap()
}

type Rows = Vec<(String, Layer, FindKind, u32)>;

fn rows(report: &Report) -> Rows {
    (report.entries())
        .map(|e| (e.rule.to_owned(), e.layer, e.kind, e.count))
        .collect()
}

/// Each option of a policy over shared rules gives the bytes and counts of
/// the same policy over rules compiled for it, over every real record, as
/// text and as a field value.
#[test]
fn a_policy_over_shared_rules_scrubs_as_one_over_its_own_rules_does() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let rules = ScrubRules::new(&config).unwrap();
    let mut pairs: Vec<(&str, Scrubber, Scrubber, ScrubScratch, Report)> = cases()
        .iter()
        .map(|c| {
            let one = own_rules(c, &config);
            let (scratch, report) = (one.scratch(), one.report());
            (c.name, one, policy_over(c, &rules), scratch, report)
        })
        .collect();
    // One pair serves every policy over the rules.
    let (mut scratch, mut report) = (rules.scratch(), rules.report());
    let paths: [&[&str]; 5] = [
        &["event", "message"],
        &["event", "user"],
        &["auth", "password"],
        &["auth", "tenant_key"],
        &["other", "note"],
    ];
    let tags = [
        "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json", "ndjson",
        "naughty", "xml", "http",
    ];
    let mut n = 0_usize;
    for_each_record_of(&tags, |r| {
        n += 1;
        // Every fourth record, so the 14 option sets run in about a minute.
        if !n.is_multiple_of(4) {
            return;
        }
        for (name, one, policy, one_scratch, one_report) in &mut pairs {
            report.clear();
            one_report.clear();
            let want = one.scrub_text_with(r.bytes, one_scratch, one_report);
            let got = policy.scrub_text_with(r.bytes, &mut scratch, &mut report);
            assert_eq!(got, want, "{name}: text of {}", r.at());
            assert_eq!(
                rows(&report),
                rows(one_report),
                "{name}: counts of {}",
                r.at()
            );
            assert_eq!(report.changed(), one_report.changed(), "{name}: {}", r.at());
            if !n.is_multiple_of(32) {
                continue;
            }
            for path in paths {
                report.clear();
                one_report.clear();
                let want = one.scrub_field_with(path, r.bytes, one_scratch, one_report);
                let got = policy.scrub_field_with(path, r.bytes, &mut scratch, &mut report);
                assert_eq!(got, want, "{name}: {path:?} of {}", r.at());
                assert_eq!(
                    rows(&report),
                    rows(one_report),
                    "{name}: {path:?} counts of {}",
                    r.at()
                );
            }
        }
    });
    assert!(n > 1_000, "{n} records");
}

#[test]
fn a_policy_builds_far_faster_than_the_rules() {
    use std::hint::black_box;
    use std::time::Instant;
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let start = Instant::now();
    let rules = black_box(ScrubRules::new(&config).unwrap());
    let compile = start.elapsed();
    let runs = 100_u32;
    let start = Instant::now();
    for _ in 0..runs {
        let policy = rules
            .policy()
            .credential_terms(field::CredentialMatcher::new(["tenant"]).unwrap())
            .except_fields(["event.user"])
            .observe_rules(["email"])
            .build()
            .unwrap();
        black_box(policy);
    }
    let policy = start.elapsed() / runs;
    eprintln!("rules build {compile:?}, policy build {policy:?}");
    assert!(
        policy * 20 < compile,
        "rules {compile:?}, policy {policy:?}"
    );
}

/// A keyword gates the upper-case text it names, as the rule's regex reads
/// it: the build and the scan lower-case the same way, so an accented or
/// Cyrillic keyword is not ruled out by a gate that folds ASCII alone.
#[test]
fn a_non_ascii_keyword_gates_the_text_it_names() {
    // The Cyrillic upper- and lower-case alphabets, in the naughty strings.
    let bytes = crate::sub::scrub::shared_tests::corpus::file_bytes("naughty-strings", "blns.txt");
    let alphabet = crate::sub::scrub::shared_tests::corpus::lines(&bytes)
        .map(|(_, line)| String::from_utf8_lossy(line).into_owned())
        .find(|line| line.contains("\u{416}\u{417}\u{418}\u{419}"))
        .expect("the Cyrillic alphabet");
    assert!(alphabet.contains("\u{436}\u{437}\u{438}\u{439}"));
    for (keyword, upper) in [
        ("\u{c9}tat", "\u{c9}TAT"),
        (
            "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
            "\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}",
        ),
        ("\u{436}\u{437}", "\u{416}\u{417}"),
        ("stra\u{df}e", "STRA\u{df}E"),
    ] {
        let config = RuleConfig::from_toml(&format!(
            "[[rules]]\nid = \"custom\"\nregex = \'\'\'{upper}=([a-z0-9]+)\'\'\'\nkeywords = [\"{keyword}\"]\n"
        ))
        .unwrap();
        let s = ScrubRules::builder()
            .layers(Layers::SECRET)
            .build(&config)
            .and_then(|rules| rules.policy().build())
            .unwrap();
        for text in [
            format!("{upper}=abc123def"),
            format!("log: {upper}=abc123def end"),
        ] {
            let (out, report) = scrub(&s, &text);
            assert_eq!(
                out.as_deref(),
                Some(text.replace("abc123def", "[CUSTOM_REDACTED]").as_str()),
                "{keyword}"
            );
            assert_eq!(report.count("custom", FindKind::Redacted), 1, "{keyword}");
        }
    }
    // The alphabet line names no keyword of these, so it holds no find.
    let s = Scrubber::new(&RuleConfig::from_toml(GITLEAKS).unwrap()).unwrap();
    let (out, _) = scrub(&s, &alphabet);
    assert_eq!(out, None);
}

/// The opt-in rule `id`, read from the toml block that holds it in
/// docs/scrub.md.
pub(super) fn opt_in_rule(id: &str) -> RuleSpec {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/scrub.md"))
        .unwrap();
    let section = doc
        .split("## Opt-in rules")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .expect("an opt-in section");
    let snippet = section
        .split("```toml\n")
        .filter_map(|s| s.split("```").next())
        .find(|block| block.contains(&format!("id = \"{id}\"")))
        .unwrap_or_else(|| panic!("no toml block holds {id}"));
    RuleConfig::from_toml(snippet).unwrap().rules.remove(0)
}

/// Text a match reads past its secret is read again up to four times the
/// text and 1 KiB, then the rule reads on from the match's end.
#[test]
fn rereads_past_a_secret_stay_linear() {
    let toml = "[[rules]]\nid = \"a\"\ndescription = \"a\"\nregex = '''(a)[^\\n]*'''\n";
    let s = Scrubber::new(&RuleConfig::from_toml(toml).unwrap()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let text = "a".repeat(10_000);
    let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
    let found = report.count("a", FindKind::Redacted);
    assert!((1..10).contains(&found), "{found}");
    assert!(out.is_some_and(|o| o.ends_with(b"aaaa")));
    // Each match in a run of bytes that start no character reads at most three on.
    let s =
        Scrubber::new(&RuleConfig::from_toml(&toml.replace("(a)[^\\n]*", r"(?-u:\x80)")).unwrap());
    let s = s.unwrap();
    linear_work(
        20_000,
        |n| "x".repeat(n),
        |text| {
            assert!(s.scrub_text(&vec![0x80; text.len()]).is_some());
        },
    );
}

/// Finds an allowlist leaves spend none of the reread bound, so a secret a
/// later masked match read past still masks.
#[test]
fn left_finds_leave_the_reread_bound_to_masked_ones() {
    let toml = "[[rules]]\nid = \"k\"\ndescription = \"k\"\nregex = '''k=([a-z]+)[^\\n]*'''\n\
                [[rules.allowlists]]\nregexes = ['''^ok$''']\n";
    let s = Scrubber::new(&RuleConfig::from_toml(toml).unwrap()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // The left finds reread most of the bound, and the masked one needs a fifth of it.
    let text = format!("{}\nk=aa k=bb{}", "k=ok ".repeat(60), "z".repeat(1800));
    let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
    assert_eq!(report.count("k", FindKind::Redacted), 2);
    let out = out.unwrap();
    assert!(memchr::memmem::find(&out, b"bb").is_none());
}

/// Each `ParameterBinding(<cmdlet>): name=...; value=...` of `out`: the
/// bound name, and whether its value is the mask.
fn parameter_bindings(out: &str) -> Vec<(String, bool)> {
    out.split("ParameterBinding(")
        .skip(1)
        .filter_map(|binding| {
            let binding = binding.replace("\\\"", "\"");
            let (_, rest) = binding.split_once("): name=\"")?;
            let (name, rest) = rest.split_once('"')?;
            let masked = rest.starts_with("; value=\"[CREDENTIAL_FIELD_REDACTED]\"");
            Some((name.to_owned(), masked))
        })
        .collect()
}

/// PowerShell module logging writes each bound parameter as
/// `ParameterBinding(<cmdlet>): name="..."; value="..."`. The value of a
/// parameter named for a credential is masked, as JSON and as raw text, in
/// the OTRF Empire records, and every other binding keeps its value.
#[test]
fn a_parameter_binding_named_for_a_credential_masks_its_value() {
    use crate::sub::scrub::shared_tests::corpus::{MANIFEST, lines, load};
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let named = [
        "SafemodeAdministratorPassword",
        "DomainAdministratorCredential",
    ];
    let source = MANIFEST.iter().find(|s| s.id == "otrf-empire").unwrap();
    match load(source, &source.files[0]) {
        None => println!("otrf-empire not in the cache: run scripts/corpus_fetch.py"),
        Some(bytes) => {
            let (mut masked, mut kept) = (0, 0);
            for (n, line) in lines(&bytes) {
                let json = s.scrub_json_with(line, &mut scratch, &mut report);
                let json = String::from_utf8_lossy(json.as_deref().unwrap_or(line)).into_owned();
                let raw = s.scrub_text_with(line, &mut scratch, &mut report);
                let raw = String::from_utf8_lossy(raw.as_deref().unwrap_or(line)).into_owned();
                for out in [json, raw] {
                    for (name, is_masked) in parameter_bindings(&out) {
                        assert_eq!(is_masked, named.contains(&name.as_str()), "{n}: {name}");
                        masked += usize::from(is_masked);
                        kept += usize::from(!is_masked);
                    }
                }
            }
            println!("otrf-empire bindings: masked {masked}, kept {kept}");
            assert_eq!((masked, kept), (24, 26_400), "bindings masked and kept");
        }
    }
    let mut wrong = Vec::new();
    // Hand-written supplements: hyperi-agent's report as text and as a JSON
    // field, then pairs that name no credential or hold no value.
    let report_lines = "ParameterBinding(Connect-Thing): name=\"Name\"; value=\"bob\"\n\
                        ParameterBinding(Connect-Thing): name=\"AdminPassword\"; value=\"hunter2\"";
    let json = serde_json::json!({ "Payload": report_lines }).to_string();
    // A `\"` inside the value doesn't close it, in text or escaped again in JSON.
    let escaped = r#"name="Password"; value="abc\" def""#.to_owned();
    let masked = r#"name="Password"; value="[CREDENTIAL_FIELD_REDACTED]""#.to_owned();
    let escaped_json = serde_json::json!({ "Payload": escaped }).to_string();
    // A bare value runs on through a quote that doesn't end it.
    let suffixed = r#"name=Password; value=abc"secret""#;
    let suffix_masked = "name=Password; value=[CREDENTIAL_FIELD_REDACTED]";
    for (text, want) in [
        (
            report_lines.to_owned(),
            report_lines.replace("hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ),
        (
            json.clone(),
            json.replace("hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        ),
        (
            "key=api_token, val=abc123 next".to_owned(),
            "key=api_token, val=[CREDENTIAL_FIELD_REDACTED] next".to_owned(),
        ),
        (
            r#"{"m":"key=api_token, val=abc123"}"#.to_owned(),
            r#"{"m":"key=api_token, val=[CREDENTIAL_FIELD_REDACTED]"}"#.to_owned(),
        ),
        (
            "name='Password' value='two words'".to_owned(),
            "name='Password' value='[CREDENTIAL_FIELD_REDACTED]'".to_owned(),
        ),
        (
            "<add key=\"DbPassword\" value=\"x9\"/>".to_owned(),
            "<add key=\"DbPassword\" value=\"[CREDENTIAL_FIELD_REDACTED]\"/>".to_owned(),
        ),
        (escaped, masked.clone()),
        // A quoted name spelled with a JSON escape.
        (
            r#"name="Pass\u0077ord"; value="secret""#.to_owned(),
            r#"name="Pass\u0077ord"; value="[CREDENTIAL_FIELD_REDACTED]""#.to_owned(),
        ),
        (suffixed.to_owned(), suffix_masked.to_owned()),
        // Pairs set apart by U+00A0 and U+3000.
        (
            "name=\"Password\"\u{a0}value=\"secret\"".to_owned(),
            "name=\"Password\"\u{a0}value=\"[CREDENTIAL_FIELD_REDACTED]\"".to_owned(),
        ),
        (
            "name=Password\u{3000}value=secret".to_owned(),
            "name=Password\u{3000}value=[CREDENTIAL_FIELD_REDACTED]".to_owned(),
        ),
        (
            serde_json::json!({ "Payload": suffixed }).to_string(),
            serde_json::json!({ "Payload": suffix_masked }).to_string(),
        ),
        (
            escaped_json,
            serde_json::json!({ "Payload": masked }).to_string(),
        ),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8_lossy(out.as_deref().unwrap_or(text.as_bytes())).into_owned();
        if out != want {
            wrong.push(format!("{text}\n  got  {out}\n  want {want}"));
        }
    }
    // An unclosed quote in a JSON string, the `""` escape and an
    // empty value leave the same bytes after a paired name as after `Password=`.
    for value in ["'secret", r#""ab"" cd""#, r#""""#, ""] {
        for json in [false, true] {
            let wrap = |text: String| {
                if json {
                    serde_json::json!({ "m": text, "other": "visible" }).to_string()
                } else {
                    text
                }
            };
            let paired = wrap(format!("name=Password; value={value}"));
            let plain = wrap(format!("Password={value}"));
            let out = s.scrub_text_with(paired.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8_lossy(out.as_deref().unwrap_or(paired.as_bytes()))
                .replacen("name=Password; value=", "Password=", 1);
            let want = s.scrub_text_with(plain.as_bytes(), &mut scratch, &mut report);
            let want =
                String::from_utf8_lossy(want.as_deref().unwrap_or(plain.as_bytes())).into_owned();
            if out != want {
                wrong.push(format!("{paired}\n  got  {out}\n  want {want}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for text in [
        "ParameterBinding(Import-Module): name=\"PassThru\"; value=\"True\"",
        "ParameterBinding(Connect-Thing): name=\"AdminPassword\"",
        "filename=\"password.txt\"; value=\"report\"",
        "name=\"Password\"; owner=\"bob\"; value=\"x\"",
        // 20,000 values on one line, each read past once: unclosed, then
        // closed by the line's last quote.
        "name='a'; value=\"b ".repeat(20_000).as_str(),
        format!("{}\"", "name=x; value=\"abc ".repeat(20_000)).as_str(),
        // An empty name at a JSON string's close.
        r#"{"m":"name=","x":"value=visible"}"#,
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        if let Some(out) = out {
            let cut = |t: &str| t.chars().take(120).collect::<String>();
            wrong.push(format!(
                "{}\n  got  {}",
                cut(text),
                cut(&String::from_utf8_lossy(&out))
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One bundled scrubber for the pair properties, built once.
static PAIR_SCRUBBER: std::sync::LazyLock<Scrubber> =
    std::sync::LazyLock::new(|| Scrubber::bundled().unwrap());

/// Pieces of text around a name/value pair: quotes, escapes, blanks and the
/// keys themselves.
const PAIR_PIECES: &[&str] = &[
    "name=", "value=", "key=", "val=", "\"", "'", "\\\"", "\\", "\\\\\\\"", "`\"", "\"\"", ";",
    ",", "&", " ", "\u{a0}", "\u{3000}", "Password", "x", "{", "}", "/>", "\n",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1024))]

    /// A value after a `name=` naming a credential is hidden wherever the same
    /// value after `Password=` is, whatever its keys, quotes, gap, surroundings
    /// or JSON wrapping.
    #[test]
    fn a_named_credential_never_reaches_the_output(
        name in proptest::sample::select(vec!["Password", "AdminPassword", "DbPassword", "api_token"]),
        keys in proptest::sample::select(vec![("name", "value"), ("key", "val"), ("field", "value"), ("header", "value")]),
        quote in proptest::sample::select(vec!["", "\"", "'"]),
        head in "Zq[a-z0-9]{6}",
        tail in "Zq[a-z0-9]{6}",
        inner in proptest::sample::select(vec!["", "\\\"", "\""]),
        gap in proptest::sample::select(vec!["; ", ", ", " ", "&", "\u{a0}", "; \u{3000}"]),
        prefix in proptest::sample::select(vec!["", "ParameterBinding(Connect-Thing): ", "<add "]),
        suffix in proptest::sample::select(vec!["", " next=1", "/>", ";"]),
        json in proptest::bool::ANY,
    ) {
        // A `"` value takes an escaped quote inside it. A bare value takes none,
        // since a quote inside it leaves where it ends a guess.
        let inner = if quote == "\"" && inner == "\\\"" { inner } else { "" };
        let (name_key, value_key) = keys;
        let text = format!(
            "{prefix}{name_key}={quote}{name}{quote}{gap}{value_key}={quote}{head}{inner}{tail}{quote}{suffix}"
        );
        let plain = format!("{prefix}{name}={quote}{head}{inner}{tail}{quote}{suffix}");
        let wrap = |text: String| if json { serde_json::json!({ "Payload": text }).to_string() } else { text };
        let s = &*PAIR_SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut scrub = |text: &str| {
            let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8_lossy(out.as_deref().unwrap_or(text.as_bytes())).into_owned();
            !out.contains(&head) && !out.contains(&tail)
        };
        let (text, plain) = (wrap(text), wrap(plain));
        let hidden = scrub(&plain);
        proptest::prop_assert!(scrub(&text) || !hidden, "{text}");
    }

    /// Text of quotes, escapes, blanks and pair keys never panics the scrub, and
    /// what it writes is UTF-8.
    #[test]
    fn pair_text_of_any_shape_never_panics(
        parts in proptest::collection::vec(proptest::sample::select(PAIR_PIECES.to_vec()), 0..24),
        json in proptest::bool::ANY,
    ) {
        let text = parts.concat();
        let text = if json { serde_json::json!({ "m": text }).to_string() } else { text };
        let s = &*PAIR_SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        proptest::prop_assert!(out.is_none_or(|out| std::str::from_utf8(&out).is_ok()));
    }
}

/// What the made-up texts of [`no_made_up_text_panics_a_scrub`] are put together from.
#[rustfmt::skip]
const MADE_UP_PIECES: &[&str] = &[
    "\"", "\"", "'", "\\\"", "\\\"", "\\\\\\\"", "\\\\\"", "\\", "\\\\", "\n", "\\\n", "\r\n",
    "(", ")", "[", "]", "{", "}", ",", ";", ":", "=", " ", " ", " ", "password=", "password: ",
    "\"password\":\"", "\\\"password\\\":\\\"", "\"password\"", "'password'", "token=", "api_key: ",
    "hunter2", "Zq0b1cde", "x", "it's", "msg=", "\"msg\":\"", "user=bob", "Bearer ",
    "Authorization: Basic ", "dXNlcjpwYXNzMTIz", "--password ", "--token=", "-p", "name=",
    "value=", "pwd", "\"\"", "''", "\\\"\\\"", "https://bob:", "@host/", "?sig=", "&",
    "cookie: a=b", "illegal header value b'", "ConvertTo-SecureString ", "mysql -u root -p",
    "sqlcmd -S h -P ", "Some(", "None", "true", "12345678", "\u{201c}", "\u{201d}", "\t", "|",
    ">", "</a>", "\\n", "%3D", "\u{e9}", "\\u0022", "\\u0027", "`\"", "%253D",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 200_000,
        rng_seed: proptest::test_runner::RngSeed::Fixed(1),
        ..proptest::prelude::ProptestConfig::default()
    })]

    /// A caller's mask may hold a quote or a backslash, which is escaped as it's written.
    #[test]
    #[ignore = "the full tier: about a minute of made-up texts"]
    fn no_made_up_text_panics_a_scrub(
        parts in proptest::collection::vec(proptest::sample::select(MADE_UP_PIECES.to_vec()), 3..17),
    ) {
        let text = parts.concat();
        let terms = field::CredentialMatcher::default_terms();
        for mask in ["[M]", "a\"b", "a\\b", "'", "a\\'b"] {
            field::mask_text(&text, terms, mask);
        }
        let s = &*PAIR_SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let held = serde_json::json!({ "m": text }).to_string();
        s.scrub_json_with(held.as_bytes(), &mut scratch, &mut report);
    }
}

/// A name with a letter written `\u0061`, one a colour code splits, a stray quote before the JSON, a
/// `\t` before a flag and a quote or bracket PowerShell reads leave no secret in the text.
#[test]
fn an_unusual_spelling_hides_no_secret() {
    let s = Scrubber::bundled().unwrap();
    let key = concat!("AK", "IA", "Z7Q2XW4RT6YP3MNB");
    for text in [
        r#"{"user":"bob","p\u0061ssword":"hunter2Xy9"}"#,
        "{\n  \"user\": \"bob\",\n  \"p\\u0061ssword\": \"hunter2Xy9\"\n}",
        r#"{"log":"{\"user\":\"bob\",\"p\\u0061ssword\":\"hunter2Xy9\"}"}"#,
        &format!(r#"Dell 27" ready {{"msg":"x\n{key} y"}}"#),
        r#"run ["ConvertTo-SecureString -Force","ConvertTo-SecureString hunter2Xy9"]"#,
        "ConvertTo-SecureString -Key ([byte[]](1..16)) -String hunter2Xy9",
        "--password \u{201d}p4 hunter2Xy9\u{201d}",
        "--password \u{2019}p4 hunter2Xy9\u{2019} x",
        r#"{"\u001b[36mpassword\u001b[0m":"hunter2Xy9"}"#,
        r#"{"pass\u001b[0mword":"hunter2Xy9"}"#,
        r#"{"cmd":"mysql\t-phunter2Xy9"}"#,
        r#"cmd="mysql -h db\n-phunter2Xy9""#,
        r#"cmd: "mysql\t -phunter2Xy9""#,
    ] {
        let json = s.scrub_json(text.as_bytes());
        for out in [
            s.scrub_text(text.as_bytes()),
            json.filter(|_| text.starts_with('{')),
        ] {
            let out = String::from_utf8(out.unwrap_or_default()).unwrap();
            let leaks = out.contains("hunter2Xy9") || out.contains(key);
            assert!(
                !leaks && (!out.is_empty() || !text.starts_with('{')),
                "{text}: {out}"
            );
        }
        assert!(s.scrub_text(text.as_bytes()).is_some(), "{text}");
    }
}

/// Whether `out` is `text` with each `[M]` in it standing for some of `text`, each of `codes` in it
/// whole.
fn holds_only(text: &str, out: &str, codes: &[&str]) -> bool {
    // Where a code or any other character of `text` starts, and where `text` ends.
    let (mut starts, mut at) = (vec![0], 0);
    while let Some(c) = text[at..].chars().next() {
        let code = codes.iter().filter(|code| text[at..].starts_with(**code));
        at += code
            .map(|code| code.len())
            .max()
            .unwrap_or_else(|| c.len_utf8());
        starts.push(at);
    }
    let mut kept = out.split("[M]").peekable();
    let first = kept.next().unwrap_or_default();
    if kept.peek().is_none() || !text.starts_with(first) || !starts.contains(&first.len()) {
        return text == out;
    }
    let mut end = first.len();
    while let Some(part) = kept.next() {
        let last = kept.peek().is_none();
        let holds = |&&at: &&usize| {
            let to = at + part.len();
            let ends = starts.contains(&to) && (!last || to == text.len());
            at >= end && ends && text[at..].starts_with(part)
        };
        let Some(at) = starts.iter().find(holds) else {
            return false;
        };
        end = at + part.len();
    }
    true
}

/// Go, .NET and Gson write `<`, `>`, `&`, `=`, `'` and `+` as `\uXXXX`, and what
/// one stands before masks as it does after the character.
#[test]
fn personal_data_after_a_json_escape_masks() {
    let s = Scrubber::bundled().unwrap();
    for (value, want) in [
        (
            r"from Bob \u003cbob@example.com\u003e",
            r"from Bob \u003c[EMAIL_REDACTED]\u003e",
        ),
        (r"\u0026bob@example.com", r"\u0026[EMAIL_REDACTED]"),
        (r"to\u003dbob%40example.com", r"to\u003d[EMAIL_REDACTED]"),
        (
            r"\\u003cbob@example.com\\u003e",
            r"\\u003c[EMAIL_REDACTED]\\u003e",
        ),
        (r"bob\u002Btag@example.com", "[EMAIL_REDACTED]"),
        (r"bob\\u002Btag@example.com", "[EMAIL_REDACTED]"),
        (r"ren\u00e9@example.com", "ren[EMAIL_REDACTED]"),
        (r"ren\\u00e9@example.com", "ren[EMAIL_REDACTED]"),
        (
            r"\u003c4111 1111 1111 1111\u003e",
            r"\u003c[CREDIT_CARD_REDACTED]\u003e",
        ),
        (
            r"\u00274111 1111 1111 1111\u0027",
            r"\u0027[CREDIT_CARD_REDACTED]\u0027",
        ),
        (
            r"\uff084111 1111 1111 1111\uff09",
            r"\uff08[CREDIT_CARD_REDACTED]\uff09",
        ),
        (
            r"card \ua0004111111111111111",
            r"card \ua000[CREDIT_CARD_REDACTED]",
        ),
        (
            r"\u003ccard\u003e4111111111111111\u003c/card\u003e",
            r"\u003ccard\u003e[CREDIT_CARD_REDACTED]\u003c/card\u003e",
        ),
        (
            r"\u003cGB82WEST12345698765432\u003e",
            r"\u003c[IBAN_REDACTED]\u003e",
        ),
        #[cfg(feature = "scrub-phone")]
        (r"\u0026+61 2 9374 4000", r"\u0026[PHONE_REDACTED]"),
        (
            r"\u003c4111 1111 1111 1112\u003e",
            r"\u003c4111 1111 1111 1112\u003e",
        ),
    ] {
        for record in [r#"{"m":"{v}"}"#, r#"INFO {"m":"{v}","n":1}"#] {
            let text = record.replace("{v}", value);
            let (out, _) = scrub(&s, &text);
            assert_eq!(out.unwrap_or(text), record.replace("{v}", want));
        }
    }
}

/// A mask beside a `\u0022`, a `\n` or a terminal code leaves it whole or takes it whole, whichever
/// layer wrote the mask.
#[test]
fn a_mask_beside_an_escape_makes_up_no_bytes() {
    let token = ::regex::Regex::new(r"\[[A-Z_]+_REDACTED\]").unwrap();
    let s = Scrubber::bundled().unwrap();
    let scrubbed = |text: &str| {
        let out = s.scrub_text(text.as_bytes());
        out.map_or_else(|| text.to_owned(), |out| String::from_utf8(out).unwrap())
    };
    for (text, want) in [
        (r"Bearer abc\u0022", r"Bearer [M]\u0022"),
        (r"?sig=abc\u0027", r"?sig=[M]\u0027"),
        (
            r#"{"m":"{\"k\":\"?sig=abc\u0022\"}"}"#,
            r#"{"m":"{\"k\":\"?sig=[M]\u0022\"}"}"#,
        ),
        (
            r"{\u0022url\u0022:\u0022https://h/?sig=abcDEF123\u0022,\u0022n\u0022:1}",
            r"{\u0022url\u0022:\u0022https://h/?sig=[M]\u0022,\u0022n\u0022:1}",
        ),
    ] {
        assert_eq!(token.replace_all(&scrubbed(text), "[M]"), want, "{text}");
    }
    let secrets = [
        "password=hunter2x9",
        "password: hunter2x9",
        "Bearer hunter2x9",
        "?sig=hunter2x9",
        "--password hunter2x9",
        "mysql -phunter2x9",
        "sqlcmd -P hunter2x9",
        "https://bob:hunter2x9@h",
        "bob@example.com",
        "4111 1111 1111 1111",
        "illegal header value b'hunter2x9'",
        concat!("AK", "IA", "Q4XZ7RNVKW3HJ2TB"),
        // Their second scrub isn't held to the first.
        "cookie: a=hunter2x9",
        "ConvertTo-SecureString hunter2x9",
    ];
    let codes = [
        r"\n",
        r"\t",
        r"\u0022",
        r"\u0027",
        r"\u0020",
        r"\u0041",
        r"\u003c",
        r"\\u0022",
        r"\u001b[5C",
        "\x1b[31m",
        "\x1b[2J",
        "\x1b[31",
    ];
    let terms = field::CredentialMatcher::default_terms();
    let key = HashKey::new(b"escape-beside-16".to_vec()).unwrap();
    let hashed = ScrubRules::new(&RuleConfig::from_toml(BUNDLED).unwrap())
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    let mut wrong = Vec::new();
    for (n, secret) in secrets.iter().enumerate() {
        // Outside JSON the `n` of `\nbob@` may be a letter of the name, as in a Windows path.
        let whole = &codes[if secret.contains('@') { 2 } else { 0 }..];
        for (a, b) in codes.iter().flat_map(|a| codes.map(|b| (a, b))) {
            for text in [
                format!("{a}{secret}{b}"),
                format!("{secret}{a}{b} x"),
                format!(r#"{{"m":"x {secret}{a}{b}","n":1}}"#),
                format!(r#"{{"m":"{a}{secret}{b}, y{a}"}}"#),
            ] {
                let once = scrubbed(&text);
                let shown = token.replace_all(&once, "[M]");
                // Any other code runs into the secret's first word, outside JSON or cut short.
                let clear = [r"\u0022", r"\u0027", r"\u001b[5C", "\x1b[31m", "\x1b[2J"].contains(a);
                let core = secret
                    .rsplit(['=', ' ', ':', '\'', '@'])
                    .find(|s| s.len() > 7);
                let core = core.filter(|_| clear && b != r"\u0041");
                if core.is_some_and(|core| once.contains(core)) {
                    wrong.push(format!("{text:?} {shown:?}, shown"));
                }
                // A header value cut short is closed again.
                let shown = shown.replace("b'[M]'", "b'[M]");
                let field = field::mask_text(&text, terms, "[M]").replace("b'[M]'", "b'[M]");
                if !holds_only(&text, &shown, whole) || !holds_only(&text, &field, whole) {
                    wrong.push(format!("{text:?} {shown:?}"));
                }
                if n < secrets.len() - 2 && scrubbed(&once) != once {
                    wrong.push(format!("{text:?} {shown:?}, scrubbed twice"));
                }
                let once = hashed.scrub_text(text.as_bytes()).unwrap_or_default();
                if n < secrets.len() - 2 && hashed.scrub_text(&once).is_some() {
                    let once = String::from_utf8_lossy(&once);
                    wrong.push(format!("{text:?} {once:?}, hashed twice"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A rule's groups are read where its match sits, so `$` sees the text after
/// it, and a mask never splits a backslash escape: masked JSON stays JSON.
#[test]
fn a_mask_leaves_json_text_json() {
    let toml = r#"[[rules]]
id = "k"
description = "k"
regex = '''k=([a-z\\]+(?:"$)?)"?'''
"#;
    let s = Scrubber::new(&RuleConfig::from_toml(toml).unwrap()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for text in [
        r#"{"m":"k=abc"}"#,
        r#"{"m":"k=abc\" x"}"#,
        r#"{"m":"x \"k=abc\\\""}"#,
    ] {
        assert!(
            serde_json::from_str::<serde_json::Value>(text).is_ok(),
            "{text}"
        );
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = out.unwrap_or_else(|| text.as_bytes().to_vec());
        let shown = String::from_utf8_lossy(&out);
        assert!(!shown.contains("abc"), "{text}: {shown}");
        assert!(
            serde_json::from_slice::<serde_json::Value>(&out).is_ok(),
            "{text}: {shown}"
        );
    }
}

/// A quote inside a credential value, written as a doubled quote or an
/// unclosed quote in a JSON string, neither leaks the value's tail nor masks
/// the text after it.
#[test]
fn a_quote_inside_a_credential_value_hides_the_whole_value() {
    // hyperi-agent's 4688 record, whose ` 2"` came through after the mask.
    let command = "tool.exe -Password \"hun`\"ter 2\" -x";
    let event = serde_json::json!({
        "event_data": { "CommandLine": command },
        "message": format!("Process Command Line:\t{command}\r\n"),
    })
    .to_string();
    let token = ["gh", "p_", "Zq8Lm3Np7Rt2Vw5Yb1Cd4Fg6Hj9Kk0Ll2Mm3"].concat();
    let token = &[token.as_str()][..];
    assert_quotes_hidden(&[
        (
            r#"Password="ab"" cd" next=1"#.to_owned(),
            &["ab", "cd"][..],
            &["next=1"][..],
        ),
        (
            r#"name="Password"; value="ab"" cd" next=1"#.to_owned(),
            &["ab", "cd"],
            &["next=1"],
        ),
        (command.to_owned(), &["hun", "ter", " 2"], &["tool.exe"]),
        (
            event,
            &["hun", "ter", " 2"],
            &["tool.exe", "Process Command Line"],
        ),
        (
            r#"{"m":"Password='secret","other":"visible"}"#.to_owned(),
            &["secret"],
            &[r#""other":"visible""#],
        ),
        (
            r#"sent Bearer "secret" to api"#.to_owned(),
            &["secret"],
            &["sent Bearer", "to api"],
        ),
        (
            r#"sent Bearer Some("secret") to api"#.to_owned(),
            &["secret"],
            &["sent Bearer", "to api"],
        ),
        (
            r#"sent Bearer b"secret" to api"#.to_owned(),
            &["secret"],
            &["sent Bearer", "to api"],
        ),
        // A matching quote in a later field doesn't close the open one.
        (
            r#"{"m":"password='secret1","other":"token='secret2'"}"#.to_owned(),
            &["secret1", "secret2"],
            &[r#""other":"token="#],
        ),
        (
            r#"{"m":"password: 'secret1","other":"token: 'secret2'"}"#.to_owned(),
            &["secret1", "secret2"],
            &[r#""other":"token: "#],
        ),
        (
            "{\"m\":\"password: \u{201c}secret\",\"other\":\"visible\"}".to_owned(),
            &["secret"],
            &[r#""other":"visible""#],
        ),
        // A quoted value inside another quoted string.
        (
            r#"msg="foo password="hunter2" bar""#.to_owned(),
            &["hunter2"],
            &[" bar"],
        ),
        // A `\` escapes the `\` after it.
        (
            r#"Password="a\\"" b" next=1"#.to_owned(),
            &[" b"],
            &["next=1"],
        ),
        ("Password=\"a\\`\" x=\"v\"".to_owned(), &["a\\"], &["x="]),
        (
            "Password=\"hunter2``\" other=\"visible\"".to_owned(),
            &["hunter2"],
            &["other="],
        ),
        // An empty value, then a stray quote.
        (
            r#"password=""" other="visible""#.to_owned(),
            &[],
            &["other="],
        ),
        // A secret before a quote that closes a string.
        (
            format!(r#"<tag attr="prefix {}">body</tag>"#, token[0]),
            token,
            &[">body"],
        ),
        (
            format!(r#"cmd "prefix {}"|grep ok"#, token[0]),
            token,
            &["|grep ok"],
        ),
        (
            format!(r#"cmd "prefix {}">out"#, token[0]),
            token,
            &[">out"],
        ),
        // A single-quoted value closed by its own quote inside a longer string.
        (
            r#"msg="foo password='ab"cd' next=1""#.to_owned(),
            &["ab", "cd"],
            &["next=1"],
        ),
        // A backslash after the next quote starts a path, not a close.
        (
            r#"tool.exe -Password "abc`" -Path "\\srv\share""#.to_owned(),
            &["abc"],
            &["-Path", "share"],
        ),
        // The next argument's opening quote, after a blank, closes nothing.
        (
            r#"tool.exe -Password "abc`" -Path "\temp""#.to_owned(),
            &["abc"],
            &["-Path", "temp"],
        ),
        (
            r#"tool.exe -Password "abc`" -Sep ",""#.to_owned(),
            &["abc"],
            &["-Sep"],
        ),
        // The value's string ends at the field's own closing quote.
        (
            r#"{"m":"Password=\"abc`\" user=alice","other":"say \" hi"}"#.to_owned(),
            &["abc"],
            &["user=alice", "say"],
        ),
        (
            r#"{"m":"Password=\"abc\"\" user=alice","other":"say \" hi"}"#.to_owned(),
            &["abc"],
            &["user=alice", "say"],
        ),
        // A quote a blank sets apart from the secret still opens it.
        (
            "users' token_foo=' Zq8Lm3Np7Rt2'next".to_owned(),
            &["Zq8Lm3Np7Rt2"],
            &["'next"],
        ),
        (
            format!(r#"cmd "a`"b" msg="prefix {}"next=1"#, token[0]),
            token,
            &["next=1"],
        ),
        // A quote in a command's password, with no string open before the
        // command, opens a run the C runtime reads on past a blank.
        (
            r#"mysql -u root -phunter" 2xyz" db"#.to_owned(),
            &["hunter", "2xyz"],
            &["-u root -p", " db"],
        ),
    ]);
}

/// A quote that ends a credential value, or one that opens the next value,
/// leaves the text after it as it was.
#[test]
fn a_quote_after_a_credential_value_leaves_what_follows() {
    let token = ["gh", "p_", "Zq8Lm3Np7Rt2Vw5Yb1Cd4Fg6Hj9Kk0Ll2Mm3"].concat();
    let token = &[token.as_str()][..];
    assert_quotes_hidden(&[
        // A value ending in a backtick or a doubled quote before the next key.
        (
            r#"password="abc`" other="visible""#.to_owned(),
            &["abc"],
            &["other="],
        ),
        // A command's password ends at the quote closing the string it sits in.
        (
            r#"cmd="mysql -phunter2xyz" other=1"#.to_owned(),
            &["hunter2xyz"],
            &["\" other=1"],
        ),
        // The `","` between the fields survives in either key order.
        (
            r#"{"password":"abc`","other":"visible"}"#.to_owned(),
            &["abc"],
            &[r#"",""#, r#""other":"visible""#],
        ),
        (
            r#"password="ab"" other="visible""#.to_owned(),
            &["ab"],
            &["other="],
        ),
        // An escaped quote, then the quote that closes the string.
        (
            format!(r#"msg="a\" {}"next=1"#, token[0]),
            token,
            &["next=1"],
        ),
        // The next value's quote after a blank.
        (
            r#"{"password": "abc`", "token": "hunter2secret"}"#.to_owned(),
            &["abc", "hunter2secret"],
            &[r#""token""#],
        ),
        // A `"` value inside a single-quoted string.
        (
            r#"note='a "b' c='d password="secret'hunter2""#.to_owned(),
            &["secret", "hunter2"],
            &["note="],
        ),
        // An apostrophe inside a word, then a quoted secret.
        (
            format!("it's 'prefix {}'next=1", token[0]),
            token,
            &["next=1"],
        ),
        // A provider token's regex holds the whole token.
        (format!(r#"val={}"tail"#, token[0]), token, &[r#""tail"#]),
        // A quote opened past the look-back.
        (
            format!("msg=\"{} {}\"next=1", "x".repeat(1100), token[0]),
            token,
            &["next=1"],
        ),
        // A skipped quote, then no close before the end.
        (r#"Password="a\"secret"""#.to_owned(), &["secret"], &[]),
        (r#"{"password":"a\"secret`"}"#.to_owned(), &["secret"], &[]),
        (
            r#"{"m":"{\"password\":\"abc`\"}"}"#.to_owned(),
            &["abc"],
            &[r#"\"}"}"#],
        ),
        (
            r#"{"m":"Password=\"abc`\" user=alice"}"#.to_owned(),
            &["abc"],
            &["user=alice"],
        ),
        (
            r#"{"m":"Password=\"abc\"\" user=alice"}"#.to_owned(),
            &["abc"],
            &["user=alice"],
        ),
        // A skipped quote, then an unrelated quoted value.
        (
            r#"tool.exe -Password "abc`" -User "alice""#.to_owned(),
            &["abc"],
            &["-User", "alice"],
        ),
        (
            r#"Password="abc`" other=visible "note""#.to_owned(),
            &["abc"],
            &["other=visible"],
        ),
        (
            r#"{"m":"Password=\"abc`\" \"other\":\"visible\""}"#.to_owned(),
            &["abc"],
            &[r#"\"other\""#],
        ),
        // A secret closed by the quote that opened it.
        (
            format!("users' password='{}'next=1", token[0]),
            token,
            &["next=1"],
        ),
        (
            format!(r#"note="'" password='{}'next=1"#, token[0]),
            token,
            &["next=1"],
        ),
        (
            format!(r#"cmd "a`"b" password="{}"next=1"#, token[0]),
            token,
            &["next=1"],
        ),
        // A CSV cell writes a quote inside it as `""`.
        (
            r#""password=""hunter2""","x""#.to_owned(),
            &["hunter2"],
            &[r#""password="#],
        ),
        // A value opening with a blank and holding a pair, with or without a
        // stray quote earlier on the line.
        (
            r#"{"password": " a='hunter2'"}"#.to_owned(),
            &["hunter2"],
            &[],
        ),
        (r#"password: ' a="hunter2"'"#.to_owned(), &["hunter2"], &[]),
        (
            r#"{"note":"'","m":"password: ' a=\"hunter2\"'"}"#.to_owned(),
            &["hunter2"],
            &[r#""note":"'""#, r#""}"#],
        ),
        (
            r#"x=" ' " password: ' a="hunter2"'"#.to_owned(),
            &["hunter2"],
            &[],
        ),
        (
            r#"token_foo=Zq8Lm3Np7Rt2" password=" a='hunter2'""#.to_owned(),
            &["hunter2"],
            &[],
        ),
        (
            r#"{"m":"say \"hi password=\" a='hunter2'\""}"#.to_owned(),
            &["hunter2"],
            &[r#""}"#],
        ),
    ]);
}

/// Lines the products reading this scrub logged, their values made up: each
/// masks as text and as a string of a record.
#[cfg(feature = "scrub-json")]
#[test]
fn a_consumers_line_masks_in_text_and_in_a_record() {
    let mut config = RuleConfig::bundled().unwrap();
    for id in ["windows-net-use-password", "windows-net-user-password"] {
        config.rules.push(RuleSpec::opt_in(id).unwrap());
    }
    let s = Scrubber::new(&config).unwrap();
    let mut wrong = Vec::new();
    for line in [
        // Quotes written as a serialiser that escapes them writes them.
        r#"{"LogLevel":"Information","Message":"body {\u0022user\u0022:\u0022bob\u0022,\u0022password\u0022:<<\u0022hunter2 xyz\u0022>>}"}"#,
        r#"{"m":"{\u0022password\u0022:<<\u0022hunter2xyz\u0022>>}"}"#,
        r#"{"m":"{\u0022password\u0022:<<\u0022it\u0027s hunter2\u0022>>,\u0022n\u0022:1}"}"#,
        r#"Dec 23 06:15:02 web1 orders[812]: {"Message":"{\u0022user\u0022:\u0022bob\u0022,\u0022password\u0022:<<\u0022hunter2xyz\u0022>>}"}"#,
        r#"WARN app: m error=API error: status 400: {"error":{"message":"bad body {\u0022client_secret\u0022:<<\u0022hunter2xyz\u0022>>}"}}"#,
        "Operation returned an invalid status\nContent: {\"detail\":\"{\\u0022client_secret\\u0022:<<\\u0022hunter2xyz\\u0022>>}\"}",
        r#"{"msg":"with \u0027token\u0027: <<\u0027hunter2 xyz\u0027>>"}"#,
        r#"{"c":"net use x: \u0022https://host/dav\u0022 <<hunter2xyz>>"}"#,
        // A name straight after an escape.
        r#"WARN app: m stderr="user=bob\ntoken: <<hunter2xyz>>""#,
        r#"WARN app: m stderr="user=bob\tapi_key=<<hunter2xyz>>""#,
        r#"{"s":"a=1\npassword=<<hunter2xyz>>"}"#,
        r#"{"url":"/x?user=bob\u0026password=<<hunter2xyz>>"}"#,
        r#"{"s":"cd c:\\x\r\nnet use x: \\\\srv\\s <<hunter2xyz>>"}"#,
        r#"{"s":"cd c:\\x\n\tnet user bob <<hunter2xyz>>"}"#,
        r#"{"s":"cd /tmp\nmysql -u root -p<<hunter2xyz>>"}"#,
        r#"{"s":"cd /tmp\nsqlcmd -S host -U sa -P <<hunter2xyz>>"}"#,
        // A command carried on, and a quote PowerShell escapes.
        "net use x: \\\\srv\\share `\r\n    <<hunter2xyz>>",
        "net use x: \\\\srv\\share ^\r\n    <<hunter2xyz>>",
        "cd c:\\x\r\nnet use x: \\\\srv\\s <<hunter2xyz>>",
        "@{Password=\"<<a`\" hunter2xyz>>\"} next=1",
        // A URL held in a URL, encoded twice.
        "GET /login?ReturnUrl=%2Fcb%3Fnext%3D%252Fapp%253Ftoken%253D<<hunter2xyz>> HTTP/1.1",
        "GET /login?next=%252Fcb%253Faccess_token%253D<<hunter2xyz>> HTTP/1.1\" 302",
        "password\u{ff1a}<<hunter2xyz>>",
        "/usr/bin/mysql -u root -p<<hunter2xyz>> db",
        "mysql -h db1 -u root -p<<hunter2xyz>> orders",
        "cd /tmp\nmysql -u root -p<<hunter2xyz>>",
        "mysqldump -u root -p<<hunter2xyz>> db",
        "sqlcmd -S host -U sa -P <<hunter2xyz>>",
        "\u{1b}[36mpassword\u{1b}[0m=\u{1b}[35m<<hunter2xyz>>\u{1b}[0m",
    ] {
        let (before, rest) = line.split_once("<<").unwrap();
        let (secret, after) = rest.split_once(">>").unwrap();
        let text = [before, secret, after].concat();
        let mut record = serde_json::json!({ "event": { "message": text } });
        s.scrub_value(&mut record);
        let held = record["event"]["message"].as_str().unwrap();
        // JSON held in a record is written again, its escapes the fewest.
        if held.contains("hunter2") || !held.contains("_REDACTED]") {
            wrong.push(format!("{text}\n  in a record {held}"));
        }
        let got = scrub(&s, &text).0.unwrap_or_default();
        let token = got.strip_prefix(before).and_then(|t| t.strip_suffix(after));
        let token = token.map(|t| t.trim_matches(['\\', '"']));
        let whole = |t: &str| {
            t.starts_with('[') && t.split_once("_REDACTED]").is_some_and(|t| t.1.is_empty())
        };
        if !token.is_some_and(whole) {
            wrong.push(format!("{text}\n  got {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Other text in the same forms stays.
    for text in [
        r#"{"m":"{\u0022user\u0022:\u0022bob\u0022,\u0022pass\u0022:true}"}"#,
        r#"{"m":"it\u0027s the token \u0022name\u0022 : none"}"#,
        r"docs: \u0022 is a quote",
        r#"{"apt":{"key_fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"}}"#,
        "GET /a?next=%252Fdocs%253Fpage%253D2 HTTP/1.1",
        "@{Name=\"a`\" b\"} next=1",
        "dir c:\\ `\r\n  echo hello",
    ] {
        assert_eq!(scrub(&s, text).0, None, "{text}");
    }
}

/// A value opening with a CSV cell's doubled quote is masked to its closing
/// doubled quote, its string's close or its line's end, in a string or out of
/// one. A blank after the opening pair is part of the value when a doubled
/// quote closes it. Outside a string, one with no close masks as an unquoted
/// value does. An empty one masks nothing past the next pair's key.
#[test]
fn a_doubled_quote_value_is_masked_to_its_close() {
    assert_quotes_hidden(&[
        // A doubled-quote value stops at its string's close.
        (
            r#"{"m":"a=\"password: \"\"hunter2\"","secret":"\"\"mysecret\"\""}"#.to_owned(),
            &["hunter2", "mysecret"],
            &[r#""secret":"#],
        ),
        (
            r#"{"msg":"a=\"password=\"\"hunter2\"\"\""}"#.to_owned(),
            &["hunter2"],
            &[r#""}"#],
        ),
        // A doubled-quote value that never closes runs to its line's end, or
        // to its string's close.
        (
            r#""password=""hunter2 and more"#.to_owned(),
            &["hunter2", "more"],
            &[r#""password="#],
        ),
        (
            r#"{"m":"a=\"password=\"\"hunter2","k":"visible"}"#.to_owned(),
            &["hunter2"],
            &[r#""k":"visible""#],
        ),
        // An empty doubled-quote value, then the next pair.
        (r#""password="",a=""b""""#.to_owned(), &[], &[",a="]),
        (r#""password="";a=""b""""#.to_owned(), &[], &[";a="]),
        // A value ending in `=` before its string's close, and one holding a
        // quote a `\` escapes.
        (
            r#""password=""dXNlcjpwYXNz=","x""#.to_owned(),
            &["dXNlcjpwYXNz"],
            &[],
        ),
        (
            r#"msg="password=""hun\"ter2" k=v"#.to_owned(),
            &["ter2"],
            &[" k=v"],
        ),
        (
            r#"{"m":"a=\"password=\"\"hun\\\"ter2\"\"\"","k":"visible"}"#.to_owned(),
            &["ter2"],
            &[r#""k":"visible""#],
        ),
        // An empty doubled-quote value glued to the next pair.
        (
            r#"a="password=""token="hunter2""#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
        (
            r#"{"m":"a=\"password=\"\"token=\"hunter2\""}"#.to_owned(),
            &["hunter2"],
            &["token=", r#""}"#],
        ),
        // PowerShell escapes a quote with a backtick, and a value may end in one.
        (
            "@{Password=\"a`\" hunter2\"} next=1".to_owned(),
            &["a`", "hunter2"],
            &["next=1"],
        ),
        (
            "password=\"hunter2`\" next=\"visible\"".to_owned(),
            &["hunter2"],
            &["next=", "visible"],
        ),
        // A blank after the empty pair, then the value and its doubled close:
        // plain, in a CSV cell and in a JSON string.
        (
            r#"password="" hunter2"""#.to_owned(),
            &["hunter2"],
            &["password="],
        ),
        (
            r#""password="" hunter2""",tail"#.to_owned(),
            &["hunter2"],
            &[r#""password="#, ",tail"],
        ),
        (
            r#"{"m":"password=\"\" hunter2\"\""}"#.to_owned(),
            &["hunter2"],
            &[r#""}"#],
        ),
        // An unquoted field opening with the doubled quote: plain, in a CSV
        // line and in a JSON string.
        (
            r#"password=""hunter2"""#.to_owned(),
            &["hunter2"],
            &["password="],
        ),
        (
            r#"id,password=""hunter2"",user"#.to_owned(),
            &["hunter2"],
            &["id,password=", ",user"],
        ),
        (
            r#"{"m":"password=\"\"hunter2\"\""}"#.to_owned(),
            &["hunter2"],
            &[r#""}"#],
        ),
        // Outside any string, a value opening with the pair and holding no
        // doubled close is read as an unquoted one: plain, in a CSV line, in
        // a JSON string, after a lone close and after a colon.
        (
            r#"password=""hunter2"#.to_owned(),
            &["hunter2"],
            &["password="],
        ),
        (
            r#"id,password=""hunter2,user"#.to_owned(),
            &["hunter2"],
            &["id,password="],
        ),
        (
            r#"{"m":"password=\"\"hunter2"}"#.to_owned(),
            &["hunter2"],
            &[r#""}"#],
        ),
        (
            r#"password=""hunter2" tail"#.to_owned(),
            &["hunter2"],
            &["password="],
        ),
        (
            r#"password: ""hunter2"#.to_owned(),
            &["hunter2"],
            &["password:"],
        ),
        // The pair's value stays empty after a blank when no doubled quote
        // closes it, and when the next pair's key follows.
        (
            r#"password="" user="bob""#.to_owned(),
            &[],
            &[" user=", "bob"],
        ),
        (r#"password="" token="""#.to_owned(), &[], &[" token="]),
        (
            r#"password=""token="hunter2""#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
    ]);
}

/// A key glued on after a generic value's stray quote stays, and so does
/// its value's mask. Raw text only: inside a JSON string the pair reader
/// runs on through `\"`.
#[test]
fn a_key_after_a_stray_quote_stays_for_its_value() {
    let s = &*PAIR_SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (text, kept) in [
        (
            r#"key=Password, val=Zq0b1cde"password="hunter2""#,
            "password=",
        ),
        ("key=Password, val=Zq0b1cde\"password= hunter2", "password="),
        ("key=Password, val=Zq0b1cde\"secret : hunter2", "secret :"),
        // A credential's name, `bearer` or a credential switch, however quoted.
        (r#"token_foo=Zq8Lm3Np7Rt2"password"=hunter2"#, "password"),
        (
            r#"{"m":"token_foo=Zq8Lm3Np7Rt2'password' : 'hunter2'"}"#,
            "password",
        ),
        (
            r#"token_foo=Zq8Lm3Np7Rt2"user[password]=hunter2"#,
            "user[password]=",
        ),
        (r#"token_foo=Zq8Lm3Np7Rt2"bearer hunter2xyz"#, "bearer"),
        (r#"token_foo=Zq8Lm3Np7Rt2"--password hunter2"#, "--password"),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8_lossy(out.as_deref().unwrap_or(text.as_bytes()));
        assert!(
            out.contains(kept)
                && !out.contains("Zq0b1cde")
                && !out.contains("Zq8Lm3Np7Rt2")
                && !out.contains("hunter2"),
            "{text} -> {out}"
        );
    }
}

/// A secret after a stray quote, a credential name or a quoted string that
/// never closes stays masked through every scrub, as text and inside a JSON
/// string.
#[test]
fn a_secret_after_a_stray_quote_stays_masked() {
    let ghp = ["gh", "p_", "Zq8Lm3Np7Rt2Vw5Yb1Cd4Fg6Hj9Kk0Ll2Mm3"].concat();
    let p = "token_foo=Zq8Lm3Np7Rt2\"";
    let rows = [
        (format!("val={ghp}\"password= hunter2"), "hunter2"),
        (format!("val={ghp}\"password = hunter2"), "hunter2"),
        (
            format!("val={ghp}\"password=\u{201c}hunter2\u{201d}"),
            "hunter2",
        ),
        (format!("val={ghp}\"Bearer abcdefgh123"), "abcdefgh123"),
        (format!("{p}password\"=hunter2"), "hunter2"),
        (
            r#"{"m":"token_foo=Zq8Lm3Np7Rt2'password' : 'hunter2'"}"#.to_owned(),
            "hunter2",
        ),
        (format!("{p}user[password]=hunter2"), "hunter2"),
        (format!("{p}--password hunter2"), "hunter2"),
        (format!("{p}bearer hunter2xyz"), "hunter2xyz"),
        (
            format!("{p}illegal header value 'hunter2secret'"),
            "hunter2secret",
        ),
        (
            format!("{p}ConvertTo-SecureString 'hunter2secret' -AsPlainText"),
            "hunter2secret",
        ),
        (format!("{p}API Key: hunter2secret"), "hunter2secret"),
        (
            format!("{p}Proxy Authentication: Custom hunter2secret"),
            "hunter2secret",
        ),
        (
            format!("{p}name\u{a0}=Password; value=hunter2secret"),
            "hunter2secret",
        ),
        (format!("{p}secr\u{200b}et=hunter2secret"), "hunter2secret"),
        ("say \"hi password='secret1\" hunter2".to_owned(), "hunter2"),
        (
            format!("{p}abc msg=\"hello password='secret1\" secret2"),
            "secret2",
        ),
    ];
    let s = &*PAIR_SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (text, secret) in &rows {
        let json = serde_json::json!({ "m": text, "other": "visible" }).to_string();
        for input in [text.as_str(), json.as_str()] {
            let mut outs = vec![s.scrub_text_with(input.as_bytes(), &mut scratch, &mut report)];
            if input.starts_with('{') {
                outs.push(s.scrub_json_with(input.as_bytes(), &mut scratch, &mut report));
                #[cfg(feature = "scrub-json")]
                {
                    let mut record: serde_json::Value = serde_json::from_str(input).unwrap();
                    s.scrub_in_place_with(&mut record, &mut scratch, &mut report);
                    outs.push(Some(record.to_string().into_bytes()));
                }
            }
            for out in outs {
                let out = String::from_utf8_lossy(out.as_deref().unwrap_or(input.as_bytes()))
                    .into_owned();
                assert!(!out.contains(secret), "{input}\n  got {out}");
            }
        }
    }
}

/// Each text, the parts of its secret and the text that must survive, as it
/// is and as a JSON string beside another field, through every scrub.
fn assert_quotes_hidden(cases: &[(String, &[&str], &[&str])]) {
    let s = &*PAIR_SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    for (text, secret, kept) in cases {
        // Each text as it is, then as a JSON string beside another field.
        let mut inputs = vec![(text.clone(), false)];
        if !text.starts_with('{') {
            inputs.push((
                serde_json::json!({ "m": text, "other": "visible" }).to_string(),
                true,
            ));
        }
        for (input, wrapped) in inputs {
            let json = input.starts_with('{');
            let mut outs = vec![(
                "text",
                s.scrub_text_with(input.as_bytes(), &mut scratch, &mut report),
            )];
            if json {
                outs.push((
                    "json",
                    s.scrub_json_with(input.as_bytes(), &mut scratch, &mut report),
                ));
                #[cfg(feature = "scrub-json")]
                {
                    let mut record: serde_json::Value = serde_json::from_str(&input).unwrap();
                    s.scrub_in_place_with(&mut record, &mut scratch, &mut report);
                    outs.push(("in place", Some(record.to_string().into_bytes())));
                }
            }
            for (how, out) in outs {
                let out = String::from_utf8_lossy(out.as_deref().unwrap_or(input.as_bytes()))
                    .into_owned();
                let leaked: Vec<_> = secret.iter().filter(|p| out.contains(*p)).collect();
                let lost: Vec<_> = kept
                    .iter()
                    .chain(wrapped.then_some(&"visible"))
                    .filter(|p| !out.contains(*p))
                    .collect();
                if !leaked.is_empty() || !lost.is_empty() {
                    wrong.push(format!(
                        "{how} {input}\n  got  {out}\n  leaked {leaked:?} lost {lost:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A redaction rewrites the values it finds and leaves every other byte as it
/// was, bytes that are not UTF-8 included, so what is lost doesn't depend on
/// whether something was found.
#[test]
fn a_redaction_leaves_invalid_bytes_outside_the_value_as_they_were() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // The windows-1258 table of the quick-xml corpus: 80 or so invalid bytes.
    let bytes = crate::sub::scrub::shared_tests::corpus::file_bytes(
        "quick-xml-documents",
        "tests/documents/encoding/windows-1258.xml",
    );
    let table = crate::sub::scrub::shared_tests::corpus::lines(&bytes)
        .map(|(_, l)| l)
        .find(|l| std::str::from_utf8(l).is_err())
        .expect("a line that isn't UTF-8")
        .to_vec();
    for (name, before, after) in [
        ("head", &b"password=hunter2 "[..], &b""[..]),
        ("tail", &b""[..], &b" password=hunter2"[..]),
        ("both", &b"token=a1 "[..], &b" secret: b2 end"[..]),
    ] {
        let mut text = before.to_vec();
        text.extend_from_slice(&table);
        text.extend_from_slice(after);
        let out = s
            .scrub_text_with(&text, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{name}: a credential was found"));
        let mut want = before.to_vec();
        want.extend_from_slice(&table);
        want.extend_from_slice(after);
        for (from, to) in [
            (&b"hunter2"[..], &b"[CREDENTIAL_FIELD_REDACTED]"[..]),
            (&b"a1"[..], &b"[CREDENTIAL_FIELD_REDACTED]"[..]),
            (&b"b2"[..], &b"[CREDENTIAL_FIELD_REDACTED]"[..]),
        ] {
            if let Some(at) = want.windows(from.len()).position(|w| w == from) {
                want.splice(at..at + from.len(), to.iter().copied());
            }
        }
        assert_eq!(out, want, "{name}");
        assert!(
            out.windows(table.len()).any(|w| w == table.as_slice()),
            "{name}"
        );
    }
    // A value that runs through an invalid byte is still masked whole.
    let text = b"password=abc\xffdef next \xe9";
    let out = s.scrub_text_with(text, &mut scratch, &mut report).unwrap();
    assert_eq!(out, b"password=[CREDENTIAL_FIELD_REDACTED] next \xe9");
    // A text that already holds the tag characters is read lossily instead.
    let text = "password=abc\u{f0000}def \u{fffd}".as_bytes();
    let mut text = text.to_vec();
    text.push(0xff);
    let out = s.scrub_text_with(&text, &mut scratch, &mut report).unwrap();
    assert!(out.starts_with(b"password=[CREDENTIAL_FIELD_REDACTED] "));
}

/// A card and an AU id written with the digits and spaces of other scripts
/// are found through the whole scrubber, gate and all.
#[test]
fn pii_in_other_digits_and_spaces_is_found_end_to_end() {
    let s = ScrubRules::builder()
        .layers(Layers::PII)
        .regions(["au"])
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().build())
        .unwrap();
    for zero in ['0', '\u{660}', '\u{ff10}', '\u{966}', '\u{1d7ce}'] {
        for space in [' ', '\u{a0}', '\u{202f}', '\u{3000}'] {
            let script = |text: &str| -> String {
                text.chars()
                    .map(|c| match c.to_digit(10) {
                        Some(d) => char::from_u32(u32::from(zero) + d).unwrap(),
                        None if c == ' ' => space,
                        None => c,
                    })
                    .collect()
            };
            for (text, token) in [
                ("card 4111 1111 1111 1111 end", "[CREDIT_CARD_REDACTED]"),
                ("pan 4111111111111111 end", "[CREDIT_CARD_REDACTED]"),
                ("tfn 123 456 782 end", "[AU_TFN_REDACTED]"),
                ("abn 53 004 085 616 end", "[AU_ABN_REDACTED]"),
                ("acn 004 085 616 end", "[AU_ACN_REDACTED]"),
                ("medicare 2428 77813 2 end", "[AU_MEDICARE_REDACTED]"),
            ] {
                let written = script(text);
                let (out, _) = scrub(&s, &written);
                let kind = text.split(' ').next().unwrap();
                let want = script(&format!("{kind} {token} end"));
                assert_eq!(out.as_deref(), Some(want.as_str()), "{written:?}");
            }
            // The same digits one off fail their check in any script.
            let (out, _) = scrub(&s, &script("card 4111 1111 1111 1112 end"));
            assert_eq!(out, None);
        }
    }
}

const REGEX_PIECES: &[&str] = &[
    "\\",
    "\\\\",
    "[",
    "]",
    "[:",
    ":]",
    "^",
    "{",
    "}",
    "{2,3}",
    "(",
    ")",
    "(?i)",
    "*",
    "+",
    "?",
    "|",
    ".",
    "a",
    "Z",
    "0",
    "-",
    "\u{e9}",
    "\u{5bc6}",
    "\u{1f600}",
    "\u{a0}",
    "'",
    "\"",
    "=",
    "$",
    "\\d",
    "\\s",
    "[a-z]",
    "\\\u{e9}",
    "\\\u{1f600}",
    "[\\\u{e9}]",
    "{\u{e9}}",
];

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1024))]

    /// A rule's regex or an allowlist's, of any text, builds, or is left out
    /// with a reason. It never panics the build.
    #[test]
    fn a_regex_of_any_text_builds_or_is_refused_never_a_panic(
        parts in proptest::collection::vec(proptest::sample::select(REGEX_PIECES.to_vec()), 0..12)
    ) {
        let re = parts.concat();
        let rule = RuleSpec {
            id: "r".to_owned(),
            regex: Some(re.clone()),
            keywords: vec!["a".to_owned()],
            allowlists: vec![AllowlistConfig { regexes: vec![re.clone()], ..AllowlistConfig::default() }],
            ..RuleSpec::default()
        };
        let config = RuleConfig {
            allowlist: Some(AllowlistConfig { regexes: vec![re], ..AllowlistConfig::default() }),
            rules: vec![rule],
            ..RuleConfig::default()
        };
        let built = ScrubRules::builder().layers(Layers::SECRET).build(&config);
        proptest::prop_assert!(built.is_ok() || built.is_err());
    }
}

/// A backslash before a non-ASCII character is no panic: RE2 reads `\` only
/// before punctuation, so the rule is left out with its reason, and a rule
/// with the character itself builds.
#[test]
fn a_backslash_before_a_non_ascii_character_leaves_the_rule_out() {
    for regex in ["sekret=\\\u{e9}", "a\\\u{1f600}b", "\\\u{5bc6}\u{5bc6}"] {
        let config = RuleConfig::from_toml(&format!(
            "[[rules]]\nid = \"r\"\nregex = \'\'\'{regex}\'\'\'\nkeywords = [\"a\"]\n"
        ))
        .unwrap();
        let rules = ScrubRules::builder()
            .layers(Layers::SECRET)
            .strictness(Strictness::Lenient)
            .build(&config)
            .unwrap();
        assert!(rules.is_empty(), "{regex}");
        let [skipped] = rules.skipped() else {
            panic!("{regex}: {:?}", rules.skipped());
        };
        assert!(matches!(skipped.reason, SkipReason::BadRegex(_)), "{regex}");
        let strict = ScrubRules::builder()
            .layers(Layers::SECRET)
            .strictness(Strictness::Strict)
            .build(&config);
        assert!(matches!(strict, Err(ScrubError::Skipped { .. })), "{regex}");
    }
    let config = RuleConfig::from_toml(
        "[[rules]]\nid = \"r\"\nregex = \'\'\'sekret=\u{e9}[a-z]+\'\'\'\nkeywords = [\"sekret\"]\n",
    )
    .unwrap();
    let rules = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .unwrap();
    assert_eq!(rules.len(), 1);
}

#[test]
fn one_rule_observes_while_the_rest_redact() {
    let text = "mail a@corp.io password=hunter2 card 4111 1111 1111 1111";
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().observe_rules(["email", FIELD_RULE]).build())
        .unwrap();
    let (out, report) = scrub(&s, text);
    assert_eq!(
        out.as_deref(),
        Some("mail a@corp.io password=hunter2 card [CREDIT_CARD_REDACTED]")
    );
    assert_eq!(report.count("email", FindKind::Observed), 1);
    assert_eq!(report.count(FIELD_RULE, FindKind::Observed), 1);
    assert_eq!(report.count("credit-card", FindKind::Redacted), 1);
}

/// What decides a value may sit any number of bytes past a cut, and a cut that keeps 4,096 more
/// masks every value decided within them.
#[test]
fn a_cut_that_keeps_4096_bytes_masks_what_they_decide() {
    let s = Scrubber::bundled().unwrap();
    let secret = "hunter2Zx9q";
    for (before, near, after) in [
        ("https://bob:", "a", "@host/"),
        ("mail ", "a", "@example.com"),
        ("value=\"", "b", "\"; name=\"DB_PASSWORD\""),
        ("value=", " ", " name=DB_PASSWORD"),
        ("secrets: [\"a\"\n , ", " ", "]"),
    ] {
        for (n, masks) in [(0, true), (100, true), (4000, true), (5000, false)] {
            let cut = before.len() + secret.len();
            let text = format!("{before}{secret}{}{after} x", near.repeat(n));
            let shown = |text: &str| {
                let out = s.scrub_text(text.as_bytes());
                out.is_none_or(|out| String::from_utf8(out).unwrap().contains(secret))
            };
            let kept = &text[..text.len().min(cut + 4096)];
            assert_eq!(!shown(kept), masks, "{before} {n}");
        }
    }
}

#[test]
fn an_allowlist_can_name_the_rules_it_covers() {
    let domain = AllowlistConfig {
        regexes: vec![r"@example\.com$".to_owned()],
        ..AllowlistConfig::default()
    };
    let s = ScrubRules::builder()
        .layers(Layers::PII)
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().allow_rules(["email"], domain).build())
        .unwrap();
    let (out, report) = scrub(&s, "a@example.com b@corp.io 4111 1111 1111 1111");
    assert_eq!(
        out.as_deref(),
        Some("a@example.com [EMAIL_REDACTED] [CREDIT_CARD_REDACTED]")
    );
    assert_eq!(report.count("email", FindKind::AllowlistedValue), 1);

    let config = RuleConfig::from_toml(
        r"
        [[rules]]
        id = 'a'
        regex = '''ka=([a-z]+)'''

        [[rules]]
        id = 'b'
        regex = '''kb=([a-z]+)'''
        ",
    )
    .unwrap();
    let skip = AllowlistConfig {
        stopwords: vec!["skip".to_owned()],
        ..AllowlistConfig::default()
    };
    let s = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .and_then(|rules| rules.policy().allow_rules(["a"], skip).build())
        .unwrap();
    let (out, report) = scrub(&s, "ka=skipme kb=skipme");
    assert_eq!(out.as_deref(), Some("ka=skipme kb=[B_REDACTED]"));
    assert_eq!(report.count("a", FindKind::AllowlistedValue), 1);
}

/// `hir` with every look-around taken out, which the string generator can't
/// draw from.
fn without_looks(hir: &regex_syntax::hir::Hir) -> regex_syntax::hir::Hir {
    use regex_syntax::hir::{Hir, HirKind, Repetition};
    let each = |parts: &[Hir]| parts.iter().map(without_looks).collect();
    match hir.kind() {
        HirKind::Look(_) => Hir::empty(),
        HirKind::Capture(c) => without_looks(&c.sub),
        HirKind::Repetition(r) => Hir::repetition(Repetition {
            sub: Box::new(without_looks(&r.sub)),
            ..r.clone()
        }),
        HirKind::Concat(parts) => Hir::concat(each(parts)),
        HirKind::Alternation(parts) => Hir::alternation(each(parts)),
        _ => hir.clone(),
    }
}

/// Pieces a text is made of for the keyword-start test: each rule's own
/// keywords join them.
const START_PIECES: &[&str] = &[
    "a",
    "Z",
    "0",
    "9",
    "_",
    ".",
    "-",
    " ",
    "\t",
    "=",
    ":",
    ":=",
    "=>",
    "|",
    ",",
    "?",
    "\"",
    "'",
    "`",
    ";",
    "\n",
    "\\n",
    "x7f",
    "abcdef0123456789",
    "ABCDEFGHIJKLMNOP",
    "+/",
    "==",
];

/// A rule searched from its keywords finds the matches `find_iter` finds,
/// on texts built from its keywords and the bytes around a secret.
#[test]
fn keyword_starts_give_the_matches_the_whole_search_gives() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11; 32]),
    );
    let (mut rules, mut matched) = (0, 0);
    for spec in &config.rules {
        let Some(re) = &spec.regex else { continue };
        let Some(starts) = rule::KeywordStarts::new(re, &spec.keywords) else {
            continue;
        };
        rules += 1;
        let compiled = rule::compile(re).unwrap();
        let regex = compiled.lazy();
        let mut pieces: Vec<String> = START_PIECES.iter().map(|p| (*p).to_owned()).collect();
        for k in &spec.keywords {
            pieces.push(k.clone());
            pieces.push(k.to_ascii_uppercase());
        }
        let around = proptest::collection::vec(proptest::sample::select(pieces), 0..8)
            .prop_map(|parts| parts.concat().into_bytes());
        // Strings the rule's own regex matches, read as it compiles them, set
        // among the pieces and sometimes cut short.
        let hir = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(&from_re2(re))
            .unwrap();
        let drawn = proptest::string::bytes_regex_parsed(&without_looks(&hir)).unwrap();
        for i in 0..60 {
            let mut text = around.new_tree(&mut runner).unwrap().current();
            for _ in 0..=(i % 3) {
                let hit = drawn.new_tree(&mut runner).unwrap().current();
                let keep = if i % 5 == 4 { hit.len() / 2 } else { hit.len() };
                text.extend_from_slice(&hit[..keep]);
                text.extend(around.new_tree(&mut runner).unwrap().current());
            }
            let mut hits = Vec::new();
            starts.hits(&text, &mut hits);
            let mut got = Vec::new();
            let mut at = 0;
            let mut from = Vec::new();
            while let Some((m, hit)) = starts.next(regex, &text, at, None, &hits) {
                at = m.end.max(m.start + 1);
                got.push(m);
                from.push(hit);
            }
            let want: Vec<_> = regex.find_iter(&text).map(|m| m.range()).collect();
            assert_eq!(
                got,
                want,
                "{} on {:?}",
                spec.id,
                String::from_utf8_lossy(&text)
            );
            // A read inside a match left in place starts within it, and one
            // past the match's keyword start gives a match the regex holds to.
            for (m, &hit) in want.iter().zip(&from) {
                for floor in [
                    m.start + 1,
                    m.start.midpoint(m.end),
                    m.end.saturating_sub(1),
                ] {
                    if floor > text.len() {
                        continue;
                    }
                    let whole = regex
                        .search(&regex_automata::Input::new(&text).range(floor..))
                        .map(|m| m.range());
                    let got = starts
                        .next(regex, &text, floor, None, &hits)
                        .map(|(m, _)| m);
                    assert_eq!(got, whole, "{} from {floor}", spec.id);
                    if let Some((past, _)) = starts.next(regex, &text, floor, Some(hit), &hits) {
                        let held = regex_automata::Input::new(&text)
                            .range(past.start..)
                            .anchored(regex_automata::Anchored::Yes);
                        assert_eq!(
                            regex.search(&held).map(|m| m.range()),
                            Some(past),
                            "{}",
                            spec.id
                        );
                    }
                }
            }
            matched += want.len();
        }
    }
    assert!(rules >= 80, "only {rules} rules search from their keywords");
    // The texts reach the rules' matches, not only their misses.
    eprintln!("{rules} rules, {matched} matches");
    assert!(matched > 2_000, "only {matched} matches");
}

/// A Fields record rendered as the JSON it reads as, member by member.
#[cfg(all(feature = "scrub-json", feature = "parse"))]
fn rendered(fields: &crate::sub::scrub::parse::Fields<'_>) -> serde_json::Value {
    use crate::sub::core::Value;

    use crate::sub::scrub::record::Record;

    let mut out = serde_json::Map::new();
    for (name, _) in fields.iter() {
        let key = name.split('.').next().unwrap_or(name);
        if out.contains_key(key) {
            continue;
        }
        let at = fields.find(&[key]).unwrap();
        let value = match fields.value(at).unwrap() {
            Value::Str(s) => serde_json::Value::String(s.into_owned()),
            _ => serde_json::from_str(&fields.text(at).unwrap()).unwrap(),
        };
        out.insert(key.to_owned(), value);
    }
    serde_json::Value::Object(out)
}

/// A report's counts, in an order that doesn't depend on the walk's.
#[cfg(feature = "scrub-json")]
fn counts(report: &Report) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = report
        .entries()
        .map(|e| {
            (
                e.rule.to_owned(),
                format!("{:?} {:?} {}", e.layer, e.kind, e.count),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// A digest is left by its own name at any depth, in a record and in JSON held
/// in one, and masks beside a credential as it does at the top level.
#[cfg(feature = "scrub-json")]
#[test]
fn a_nested_digest_reads_by_its_own_name() {
    const HEX: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const FIELD: &str = "[CREDENTIAL_FIELD_REDACTED]";
    const KEY: &str = "[GENERIC_API_KEY_REDACTED]";
    let s = Scrubber::bundled().unwrap();
    let parents = ["apt", "api", "access_log_configuration_settings"];
    for (names, want) in [
        (&["key_fingerprint"][..], &[HEX][..]),
        (&["Key Fingerprint"], &[HEX]),
        (&["keySha1"], &[HEX]),
        (&["api_key", "key_fingerprint"], &[FIELD, KEY]),
        (&["token"], &[FIELD]),
        (&["client_secret"], &[FIELD]),
    ] {
        let row = |values: &[&str]| -> serde_json::Value {
            names.iter().copied().zip(values.iter().copied()).collect()
        };
        let (member, want) = (row(&[HEX, HEX]), row(want));
        assert_eq!(scrubbed_three_ways(&s, &member).0, want);
        for parent in parents {
            let (nested, want) = (
                serde_json::json!({parent: member}),
                serde_json::json!({parent: want}),
            );
            assert_eq!(scrubbed_three_ways(&s, &nested).0, want);
            let held = scrubbed_three_ways(&s, &serde_json::json!({"m": nested.to_string()})).0;
            let got: serde_json::Value = serde_json::from_str(held["m"].as_str().unwrap()).unwrap();
            assert_eq!(got, want, "held");
        }
    }
    // `hash` alone is no key's name, so the name above it says what it is.
    let api = scrubbed_three_ways(&s, &serde_json::json!({"api": {"hash": HEX}})).0;
    assert_eq!(api, serde_json::json!({"api": {"hash": KEY}}));
}

/// Scrubs `value` as a serde Value and as raw bytes, compact and pretty, and
/// an object compact through an `ndjson` layer, and checks all agree, report
/// included.
/// Returns the serde answer and report.
#[cfg(feature = "scrub-json")]
fn scrubbed_three_ways(
    s: &Scrubber,
    value: &serde_json::Value,
) -> (serde_json::Value, Vec<(String, String)>) {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut want = value.clone();
    let changed = s.scrub_value_with(&mut want, &mut scratch, &mut report);
    let want_counts = counts(&report);
    report.clear();
    let copy = s.scrub_with(value, &mut scratch, &mut report);
    assert_eq!((&*copy, matches!(copy, Cow::Owned(_))), (&want, changed));
    assert_eq!(counts(&report), want_counts);
    for text in [
        serde_json::to_string(value).unwrap(),
        serde_json::to_string_pretty(value).unwrap(),
    ] {
        report.clear();
        let out = s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report);
        let got: serde_json::Value =
            serde_json::from_slice(out.as_deref().unwrap_or(text.as_bytes())).unwrap();
        assert_eq!(got, want, "{text}");
        assert_eq!(counts(&report), want_counts, "{text}");
        report.clear();
        let mut line = JsonBytes(text.clone().into_bytes());
        let changed = s.scrub_in_place_with(&mut line, &mut scratch, &mut report);
        assert_eq!(changed, out.is_some(), "{text}");
        assert_eq!(
            line.0,
            out.unwrap_or_else(|| text.clone().into_bytes()),
            "{text}"
        );
        assert_eq!(counts(&report), want_counts, "{text}");
    }
    // An `ndjson` record is an object.
    #[cfg(feature = "parse")]
    if value.is_object() {
        let plan = crate::sub::scrub::record::LayerPlan::from_chain(
            "ndjson",
            &crate::sub::scrub::parse::Parsers::new(),
        );
        let text = serde_json::to_string(value).unwrap();
        report.clear();
        let out = s.scrub_layered_with(&plan.unwrap(), text.as_bytes(), &mut scratch, &mut report);
        let got: serde_json::Value =
            serde_json::from_slice(out.as_deref().unwrap_or(text.as_bytes())).unwrap();
        assert_eq!(got, want, "layered {text}");
        assert_eq!(counts(&report), want_counts, "layered {text}");
    }
    (want, want_counts)
}

/// A field written after a `syslog > cef` chain's: its name, bytes and hint.
#[cfg(all(feature = "scrub-json", feature = "parse"))]
type SourceRow<'r> = (&'r str, &'r [u8], crate::sub::scrub::parse::Hint);

/// A case's name, the rows written after the chain's, and the value every
/// source must give at each JSON pointer.
#[cfg(all(feature = "scrub-json", feature = "parse"))]
type SourceCase<'r> = (
    &'r str,
    &'r [SourceRow<'r>],
    &'r [(&'r str, serde_json::Value)],
);

/// The mask a credential field's value gets.
#[cfg(feature = "scrub-json")]
const CREDENTIAL_MASK: &str = "[CREDENTIAL_FIELD_REDACTED]";

/// Scrubs each case's record as a serde Value, as raw JSON bytes, as
/// layered ndjson and as the fields of a `syslog > cef` chain, and checks
/// every source gives the same output, the same counts and each expected value.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
fn assert_every_source(cases: &[SourceCase<'_>]) {
    assert_every_source_by(&Scrubber::new(&RuleConfig::default()).unwrap(), cases);
}

/// [`assert_every_source`] with the scrubber `s`.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
fn assert_every_source_by(s: &Scrubber, cases: &[SourceCase<'_>]) {
    use crate::sub::scrub::format;
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, ParsePlan, Parsers};

    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let plan = ParsePlan::from_chain("syslog > cef", &registry).unwrap();
    let line = b"<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 \
        suser=bob msg=paid with 4111 1111 1111 1111 from alice@example.com";
    for (name, rows, checks) in cases {
        let mut fields = Fields::new();
        plan.parse(line, &mut fields);
        for (field, bytes, hint) in *rows {
            fields.field(field, FieldValue::borrowed(bytes, *hint));
        }
        let original = rendered(&fields);
        let (want, want_counts) = scrubbed_three_ways(s, &original);
        for (pointer, value) in *checks {
            assert_eq!(
                want.pointer(pointer),
                Some(value),
                "{name}: {pointer} in {want}"
            );
        }
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let changed = s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
        assert_eq!(changed, want != original, "{name}");
        assert_eq!(rendered(&fields), want, "{name}");
        assert_eq!(counts(&report), want_counts, "{name}");
    }
}

/// Scrubs each record as written, as raw JSON and layered ndjson, and as a
/// serde Value, which sorts its keys, and checks every source and order
/// gives the same output, the same counts and each expected value.
#[cfg(feature = "scrub-json")]
fn assert_any_order(records: &[(&str, &[(&str, serde_json::Value)])]) {
    assert_any_order_by(&Scrubber::new(&RuleConfig::default()).unwrap(), records);
}

/// [`assert_any_order`] with the scrubber `s`.
#[cfg(feature = "scrub-json")]
fn assert_any_order_by(s: &Scrubber, records: &[(&str, &[(&str, serde_json::Value)])]) {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let read = |text: &str, out: Option<Vec<u8>>| -> serde_json::Value {
        serde_json::from_slice(out.as_deref().unwrap_or(text.as_bytes())).unwrap()
    };
    for (text, checks) in records {
        let (want, want_counts) = scrubbed_three_ways(s, &serde_json::from_str(text).unwrap());
        for (pointer, value) in *checks {
            assert_eq!(
                want.pointer(pointer),
                Some(value),
                "{text}: {pointer} in {want}"
            );
        }
        report.clear();
        let out = s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report);
        assert_eq!(read(text, out), want, "raw {text}");
        assert_eq!(counts(&report), want_counts, "raw {text}");
        #[cfg(feature = "parse")]
        {
            let plan = crate::sub::scrub::record::LayerPlan::from_chain(
                "ndjson",
                &crate::sub::scrub::parse::Parsers::new(),
            );
            report.clear();
            let out =
                s.scrub_layered_with(&plan.unwrap(), text.as_bytes(), &mut scratch, &mut report);
            assert_eq!(read(text, out), want, "layered {text}");
            assert_eq!(counts(&report), want_counts, "layered {text}");
        }
    }
}

/// A sibling's name or a command-line flag names a value, list or object,
/// and every source masks it the same way. Every header value is masked.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_named_value_scrubs_the_same_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let mask = CREDENTIAL_MASK;
    assert_every_source(&[
        (
            "a sibling or a flag names a value at the root",
            &[
                ("name", b"password", Hint::Text),
                ("value", b"hunter2Zx9", Hint::Text),
                ("args", br#"["--password", "hunter2Zx9", "-v"]"#, Hint::Json),
            ],
            &[
                ("/value", mask.into()),
                ("/args", serde_json::json!(["--password", mask, "-v"])),
            ],
        ),
        (
            "a sibling or a flag names a list or object",
            &[
                ("name", b"password", Hint::Text),
                ("value", br#"{"literal": "hunter2Zx9"}"#, Hint::Json),
                (
                    "args",
                    br#"["--password", {"literal": "hunter2Zx9"}, "-token", ["hunter2Zx9"], "-v"]"#,
                    Hint::Json,
                ),
                (
                    "env",
                    br#"[{"name": "password", "value": ["hunter2Zx9"]}, ["password", {"v": "hunter2Zx9"}], ["--password", ["hunter2Zx9"]]]"#,
                    Hint::Json,
                ),
            ],
            &[
                ("/value", mask.into()),
                (
                    "/args",
                    serde_json::json!(["--password", mask, "-token", mask, "-v"]),
                ),
                (
                    "/env",
                    serde_json::json!([
                        {"name": "password", "value": mask},
                        ["password", mask],
                        ["--password", mask]
                    ]),
                ),
            ],
        ),
        (
            "a pair's role is its key's last word, and any credential name names every value",
            &[
                (
                    "env",
                    br#"[{"name": "password", "Name": "password", "value": "hunter2Zx9"},
                         {"name": "DB_PASSWORD", "key": "db", "value": "hunter2Zx9"},
                         {"name": "region", "value": "us-east-1"},
                         {"name": "region", "key": "zone", "value": "us-east-1"},
                         {"type": "password", "value": "hunter2Zx9"},
                         {"type": "string", "value": "us-east-1"},
                         {"name": "password", "values": ["hunter2Zx9"]}]"#,
                    Hint::Json,
                ),
                (
                    "parameters",
                    br#"[{"parameterKey": "DBPassword", "parameterValue": "hunter2Zx9"},
                         {"OutputKey": "AdminPassword", "OutputValue": "hunter2Zx9"},
                         {"ParameterKey": "Stage", "ParameterValue": "prod"}]"#,
                    Hint::Json,
                ),
                ("passcode", b"Zq84kX27", Hint::Text),
            ],
            &[
                (
                    "/env",
                    serde_json::json!([
                        {"name": "password", "Name": "password", "value": mask},
                        {"name": "DB_PASSWORD", "key": "db", "value": mask},
                        {"name": "region", "value": "us-east-1"},
                        {"name": "region", "key": "zone", "value": "us-east-1"},
                        {"type": "password", "value": mask},
                        {"type": "string", "value": "us-east-1"},
                        {"name": "password", "values": mask}
                    ]),
                ),
                (
                    "/parameters",
                    serde_json::json!([
                        {"parameterKey": "DBPassword", "parameterValue": mask},
                        {"OutputKey": "AdminPassword", "OutputValue": mask},
                        {"ParameterKey": "Stage", "ParameterValue": "prod"}
                    ]),
                ),
                ("/passcode", mask.into()),
            ],
        ),
        (
            "every value under a key holding the word headers",
            &[
                (
                    "headers",
                    br#"[["host", "example.com"], ["x-custom", "hunter2Zx9"]]"#,
                    Hint::Json,
                ),
                (
                    "request_headers",
                    br#"[{"name": "X-Custom", "val": "hunter2Zx9"}]"#,
                    Hint::Json,
                ),
                (
                    "headers_in",
                    br#"[{"name": "X-Custom", "value": "hunter2Zx9"}]"#,
                    Hint::Json,
                ),
                ("requestHeaders", br#"{"X-Custom": "hunter2Zx9"}"#, Hint::Json),
                ("HTTPHeaders", br#"{"X-Custom": "hunter2Zx9"}"#, Hint::Json),
                (
                    "subheaders",
                    br#"[{"name": "X-Custom", "value": "plain"}]"#,
                    Hint::Json,
                ),
            ],
            &[
                ("/headers", serde_json::json!([["host", mask], ["x-custom", mask]])),
                (
                    "/request_headers",
                    serde_json::json!([{"name": "X-Custom", "val": mask}]),
                ),
                (
                    "/headers_in",
                    serde_json::json!([{"name": "X-Custom", "value": mask}]),
                ),
                ("/requestHeaders", serde_json::json!({"X-Custom": mask})),
                ("/HTTPHeaders", serde_json::json!({"X-Custom": mask})),
                (
                    "/subheaders",
                    serde_json::json!([{"name": "X-Custom", "value": "plain"}]),
                ),
            ],
        ),
    ]);
    // A raw duplicate `value` reads under the name like the first.
    let s = Scrubber::bundled().unwrap();
    let raw = br#"{"env":[{"name":"password","value":"decoy","value":"hunter2Zx9"}]}"#;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let out = s.scrub_json_with(raw, &mut scratch, &mut report).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        !out.contains("hunter2Zx9") && !out.contains("decoy"),
        "{out}"
    );
}

/// A label member names the sibling its key starts with, as CEF's
/// `cs1Label=Password cs1=...` does, from every source and through a CEF layer.
/// A value a label and a pair's name both name masks when either is a credential.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_label_names_its_sibling_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let mask = CREDENTIAL_MASK;
    assert_every_source(&[(
        "a label names its sibling",
        &[
            ("cs1Label", b"Password", Hint::Text),
            ("cs1", b"hunter2Zx9", Hint::Text),
            ("cs2Label", b"Region", Hint::Text),
            ("cs2", b"us-east-1", Hint::Text),
            ("note", br#"{"label": "Password", "x": "kept"}"#, Hint::Json),
            (
                "labelled",
                br#"{"valueLabel": "Password", "value": "hunter2Zx9", "name": "x"}"#,
                Hint::Json,
            ),
            (
                "plain",
                br#"{"valueLabel": "Region", "value": "us-east-1", "name": "zone"}"#,
                Hint::Json,
            ),
        ],
        &[
            ("/cs1Label", "Password".into()),
            ("/cs1", mask.into()),
            ("/cs2", "us-east-1".into()),
            ("/labelled/value", mask.into()),
            ("/plain/value", "us-east-1".into()),
            (
                "/note",
                serde_json::json!({"label": "Password", "x": "kept"}),
            ),
        ],
    )]);
    let mut registry = crate::sub::scrub::parse::Parsers::new();
    crate::sub::scrub::format::register_stock(&mut registry).unwrap();
    let plan = crate::sub::scrub::record::LayerPlan::from_chain("syslog > cef", &registry).unwrap();
    let line = "<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login|5|cs1Label=Password cs1=hunter2Zx9 suser=bob";
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let out = s
        .scrub_layered_with(&plan, line.as_bytes(), &mut scratch, &mut report)
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.ends_with("cs1Label=Password cs1=[CREDENTIAL_FIELD_REDACTED] suser=bob"),
        "{out}"
    );
}

/// A kind member's anchor words give the PII checks of every other member,
/// and of every value below one, their context, whatever the key order. They
/// never make a value a credential, and every source masks the same way.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_kind_anchors_the_same_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let card = "[CREDIT_CARD_REDACTED]";
    assert_every_source(&[
        (
            "a kind names the root's other members",
            &[
                ("type", b"card", Hint::Text),
                ("number", b"4111111111111111", Hint::Text),
            ],
            &[("/number", card.into())],
        ),
        (
            "a kind names what a list or object holds",
            &[
                ("type", b"card", Hint::Text),
                ("number", br#"["4111111111111111"]"#, Hint::Json),
                ("detail", br#"{"v": {"w": "4111111111111111"}}"#, Hint::Json),
                (
                    "ids",
                    br#"[{"type": "card", "number": ["4111111111111111"], "detail": {"v": "4111111111111111"}}]"#,
                    Hint::Json,
                ),
            ],
            &[
                ("/number", serde_json::json!([card])),
                ("/detail/v/w", card.into()),
                ("/ids/0/number", serde_json::json!([card])),
                ("/ids/0/detail/v", card.into()),
            ],
        ),
        (
            "every kind at the root anchors every member",
            &[
                ("type", b"card", Hint::Text),
                ("brand", b"account", Hint::Text),
                ("detail", br#"{"number": 4111111111111111}"#, Hint::Json),
            ],
            &[("/detail/number", card.into())],
        ),
        (
            "nested kinds in either order, a pair's value too, none matching",
            &[(
                "ids",
                    br#"[{"type": "card", "brand": "account", "detail": {"number": 4111111111111111}},
                        {"brand": "account", "type": "card", "detail": {"v": ["4111111111111111"]}},
                        {"type": "account", "category": "card", "detail": {"n": "4111111111111111"}},
                        {"type": "card", "name": "primary", "value": {"number": 4111111111111111, "s": "4111111111111111"}},
                        {"type": "account", "brand": "user", "detail": {"n": "4111111111111111"}}]"#,
                Hint::Json,
            )],
            &[
                ("/ids/0/detail/number", card.into()),
                ("/ids/1/detail/v", serde_json::json!([card])),
                ("/ids/2/detail/n", card.into()),
                ("/ids/3/value", serde_json::json!({"number": card, "s": card})),
                ("/ids/4/detail/n", "4111111111111111".into()),
            ],
        ),
        (
            "kinds in the other order",
            &[
                ("brand", b"account", Hint::Text),
                ("type", b"card", Hint::Text),
                ("name", b"primary", Hint::Text),
                ("value", br#"{"number": 4111111111111111}"#, Hint::Json),
            ],
            &[("/value/number", card.into())],
        ),
    ]);
    assert_any_order(&[
        (
            r#"{"type":"card","brand":"account","detail":{"number":4111111111111111}}"#,
            &[("/detail/number", card.into())],
        ),
        (
            r#"{"brand":"account","type":"card","detail":{"number":4111111111111111}}"#,
            &[("/detail/number", card.into())],
        ),
        (
            r#"{"type":"card","name":"primary","value":{"number":4111111111111111,"s":["4111111111111111"]}}"#,
            &[("/value", serde_json::json!({"number": card, "s": [card]}))],
        ),
        (
            r#"{"type":"account","category":"card","detail":{"n":"4111111111111111"}}"#,
            &[("/detail/n", card.into())],
        ),
        (
            r#"{"type":"account","brand":"user","detail":{"n":"4111111111111111","m":4111111111111111}}"#,
            &[(
                "/detail",
                serde_json::json!({"n": "4111111111111111", "m": 4_111_111_111_111_111_u64}),
            )],
        ),
    ]);
}

/// With `au` on, an AU number's kind, a pair's name, a flag and a key each
/// anchor its check, a kind of several words included, in either key order,
/// as do words split apart as `TFNo` and `medi_care` are, and a value under
/// no AU word or inside a longer word is left. With no region nothing AU
/// masks.
#[cfg(feature = "scrub-json")]
#[test]
fn au_kinds_pairs_flags_and_keys_anchor_with_the_region_on() {
    let pii_only = |regions: &[&str]| {
        ScrubRules::builder()
            .layers(Layers::PII)
            .regions(regions.iter().copied())
            .build(&RuleConfig::default())
            .and_then(|rules| rules.policy().build())
            .unwrap()
    };
    let (tfn, abn) = ("[AU_TFN_REDACTED]", "[AU_ABN_REDACTED]");
    let records = [
        (
            r#"{"type":"tfn","number":"123456782"}"#,
            serde_json::json!({"type": "tfn", "number": tfn}),
        ),
        (
            r#"{"number":123456782,"type":"Tax File Number"}"#,
            serde_json::json!({"number": tfn, "type": "Tax File Number"}),
        ),
        (
            r#"{"type":"Medicare Card","number":"2428778132"}"#,
            serde_json::json!({"type": "Medicare Card", "number": "[AU_MEDICARE_REDACTED]"}),
        ),
        (
            r#"{"type":"Australian Business Number","number":"53004085616"}"#,
            serde_json::json!({"type": "Australian Business Number", "number": abn}),
        ),
        (
            r#"{"type":"card","brand":"abn","detail":{"n":"123456782"}}"#,
            serde_json::json!({"type": "card", "brand": "abn", "detail": {"n": "123456782"}}),
        ),
        (
            r#"{"name":"abn","value":"53004085616"}"#,
            serde_json::json!({"name": "abn", "value": abn}),
        ),
        (
            r#"{"args":["--abn",51824753556,"--tfn",123456782,"--verbose",123456782]}"#,
            serde_json::json!({"args": ["--abn", abn, "--tfn", tfn, "--verbose", 123_456_782]}),
        ),
        (
            r#"{"abn":53004085616,"TFNs":["123456782"],"tax_file_no":"123456782"}"#,
            serde_json::json!({"abn": abn, "TFNs": [tfn], "tax_file_no": tfn}),
        ),
        (
            r#"{"TFNo":"123456782","a":{"TFNo":123456782},"tf_no":"123456782"}"#,
            serde_json::json!({"TFNo": tfn, "a": {"TFNo": tfn}, "tf_no": tfn}),
        ),
        (
            r#"{"type":"TFNo","number":"123456782"}"#,
            serde_json::json!({"type": "TFNo", "number": tfn}),
        ),
        (
            r#"{"MediCare":"2428778132","medi_care":2428778132}"#,
            serde_json::json!({"MediCare": "[AU_MEDICARE_REDACTED]", "medi_care": "[AU_MEDICARE_REDACTED]"}),
        ),
        (
            r#"{"outfname":"report-20240113.csv","abnormal":"53004085616"}"#,
            serde_json::json!({"outfname": "report-20240113.csv", "abnormal": "53004085616"}),
        ),
        (
            r#"{"msg":"exited abnormally 53 004 085 616"}"#,
            serde_json::json!({"msg": "exited abnormally 53 004 085 616"}),
        ),
    ];
    let (au, none) = (pii_only(&["au"]), pii_only(&[]));
    for (text, want) in &records {
        let scrub = |s: &Scrubber| -> serde_json::Value {
            let out = s.scrub_json_with(text.as_bytes(), &mut s.scratch(), &mut s.report());
            serde_json::from_slice(out.as_deref().unwrap_or(text.as_bytes())).unwrap()
        };
        assert_eq!(&scrub(&au), want, "au {text}");
        let unchanged: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(scrub(&none), unchanged, "no region {text}");
    }
}

/// A config's `[pii] regions` turns a region on as the builder does, and a
/// region no check names fails the build either way, listing the known ones.
#[test]
fn a_config_or_the_builder_names_a_region() {
    let config = RuleConfig::from_toml("[pii]\nregions = [\"au\"]\n").unwrap();
    assert_eq!(config.pii.regions, ["au"]);
    let ids = |rules: &ScrubRules| -> Vec<String> {
        let ids = rules.0.pii.iter().map(pii::Pii::id);
        ids.map(str::to_owned).collect()
    };
    let by_config = ScrubRules::new(&config).unwrap();
    assert!(ids(&by_config).contains(&"au-tfn".to_owned()));
    let by_builder = ScrubRules::builder()
        .regions(["au"])
        .build(&RuleConfig::default())
        .unwrap();
    assert_eq!(ids(&by_config), ids(&by_builder));
    let unknown = RuleConfig::from_toml("[pii]\nregions = [\"xx\"]\n").unwrap();
    for err in [
        ScrubRules::new(&unknown).unwrap_err(),
        ScrubRules::builder()
            .regions(["xx"])
            .build(&RuleConfig::default())
            .unwrap_err(),
    ] {
        assert_eq!(
            err.to_string(),
            "scrub: unknown PII region \"xx\", known: au"
        );
    }
    assert!(RuleConfig::from_toml("[pii]\nregion = [\"au\"]\n").is_err());
}

/// With no region on, the default checks read a card word whole: a key
/// holds it exactly, a name in text holds it or its plural, and a kind or a
/// switch is it. A plural or acronym key, a word split by `_` and a kind with
/// other words leave the number.
#[cfg(feature = "scrub-json")]
#[test]
fn default_checks_read_a_card_word_whole() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let n = "4111111111111111";
    let card = "[CREDIT_CARD_REDACTED]";
    let records = [
        (
            format!(r#"{{"card":"{n}"}}"#),
            serde_json::json!({"card": card}),
        ),
        (
            format!(r#"{{"customer_cc":"{n}"}}"#),
            serde_json::json!({"customer_cc": card}),
        ),
        (
            format!(r#"{{"msg":"cards {n}"}}"#),
            serde_json::json!({"msg": format!("cards {card}")}),
        ),
        (
            format!(r#"{{"msg":"ccNums={n}"}}"#),
            serde_json::json!({"msg": format!("ccNums={card}")}),
        ),
        (
            format!(r#"{{"type":"Debit Card","n":"{n}"}}"#),
            serde_json::json!({"type": "Debit Card", "n": card}),
        ),
        (
            format!(r#"{{"cards":"{n}"}}"#),
            serde_json::json!({"cards": n}),
        ),
        (
            format!(r#"{{"PANs":["{n}"],"customerCCs":"{n}","IDs":"{n}"}}"#),
            serde_json::json!({"PANs": [n], "customerCCs": n, "IDs": n}),
        ),
        (
            format!(r#"{{"msg":"c_c={n}"}}"#),
            serde_json::json!({"msg": format!("c_c={n}")}),
        ),
        (
            format!(r#"{{"type":"Medicare Card","n":"{n}"}}"#),
            serde_json::json!({"type": "Medicare Card", "n": n}),
        ),
        (
            format!(r#"{{"type":"card number","n":"{n}"}}"#),
            serde_json::json!({"type": "card number", "n": n}),
        ),
    ];
    let mut wrong = Vec::new();
    for (text, want) in &records {
        let out = s.scrub_json_with(text.as_bytes(), &mut s.scratch(), &mut s.report());
        let got: serde_json::Value =
            serde_json::from_slice(out.as_deref().unwrap_or(text.as_bytes())).unwrap();
        if &got != want {
            wrong.push(format!("{text}: {got}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A value under a kind's anchor words alone masks only where its own PII
/// check finds something, from every source and in either key order. A
/// sibling's name still makes a value a credential.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn an_anchor_never_makes_a_value_a_credential() {
    use crate::sub::scrub::parse::Hint;

    let (mask, card) = (CREDENTIAL_MASK, "[CREDIT_CARD_REDACTED]");
    let ok = || serde_json::json!({"status": "ok"});
    assert_every_source(&[(
        "anchors at the root and nested",
        &[
            ("type", b"card", Hint::Text),
            ("brand", b"visa", Hint::Text),
            ("value", br#"{"status": "ok"}"#, Hint::Json),
            ("note", b"hello", Hint::Text),
            (
                "ids",
                br#"[{"type": "card", "value": {"status": "ok"}}, {"value": "hello", "type": "card"},
                    {"type": "card", "value": "4111111111111111"}, {"value": {"a": 1}, "name": "password"}]"#,
                Hint::Json,
            ),
        ],
        &[
            ("/value", ok()),
            ("/note", "hello".into()),
            ("/ids/0/value", ok()),
            ("/ids/1/value", "hello".into()),
            ("/ids/2/value", card.into()),
            ("/ids/3/value", mask.into()),
        ],
    )]);
    assert_any_order(&[
        (
            r#"{"type":"card","brand":"visa","value":{"status":"ok"}}"#,
            &[("/value", ok())],
        ),
        (
            r#"{"value":{"status":"ok"},"brand":"visa","type":"card"}"#,
            &[("/value", ok())],
        ),
        (
            r#"{"type":"card","value":{"status":"ok"}}"#,
            &[("/value", ok())],
        ),
        (
            r#"{"type":"card","value":"hello"}"#,
            &[("/value", "hello".into())],
        ),
        (
            r#"{"value":"hello","type":"card"}"#,
            &[("/value", "hello".into())],
        ),
        (
            r#"{"type":"card","value":"4111111111111111"}"#,
            &[("/value", card.into())],
        ),
        (
            r#"{"value":"4111111111111111","type":"card"}"#,
            &[("/value", card.into())],
        ),
        (
            r#"{"name":"password","value":{"a":1}}"#,
            &[("/value", mask.into())],
        ),
        (
            r#"{"value":{"a":1},"name":"password"}"#,
            &[("/value", mask.into())],
        ),
    ]);
}

/// A JSON body held in a string masks a credential's list or object whole as
/// one quoted token, from every source, and a list under any other name
/// stays.
#[cfg(feature = "scrub-json")]
#[test]
fn a_json_body_in_a_string_masks_a_credential_container_whole() {
    let body = |inner: &str| serde_json::Value::from(format!(r#"{{"user":"bob",{inner}}}"#));
    let masked = body(&format!(r#""password":"{CREDENTIAL_MASK}""#));
    assert_any_order(&[
        (
            r#"{"body":"{\"user\":\"bob\",\"password\":[\"hunter2xyz\"]}"}"#,
            &[("/body", masked.clone())],
        ),
        (
            r#"{"body":"{\"user\":\"bob\",\"password\":{\"new\": \"hunter2xyz\"}}"}"#,
            &[("/body", masked)],
        ),
        (
            r#"{"body":"{\"user\":\"bob\",\"roles\":[\"admin\", \"ops\"]}"}"#,
            &[("/body", body(r#""roles":["admin", "ops"]"#))],
        ),
    ]);
}

/// A flag, `--password=` too, names the one item after it, read under the
/// list's own parent, so a name such as `key` that is a credential only
/// under its parent reads it. Other dash-led text, as a bullet is, names the
/// item after it where it reads as a credential name, so `- reset password`
/// does. A bare word does too in a list holding a flag, as `password` in
/// `mysql --db password S` does, but a list of field names names nothing.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_flag_names_its_argument_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let mask = CREDENTIAL_MASK;
    assert_every_source(&[(
        "flags and dash-led text in lists",
        &[
            ("tls", br#"[["--key", "s3cretQv7"]]"#, Hint::Json),
            (
                "api",
                br#"[["--key", {"v": "s3cretQv7"}], ["-key", 87654321]]"#,
                Hint::Json,
            ),
            (
                "args",
                br#"["--password", "s3cretQv7", ["--password", "s3cretQv7"]]"#,
                Hint::Json,
            ),
            (
                "steps",
                br#"["- reset password", {"status": "ok"}, "- note", "hello"]"#,
                Hint::Json,
            ),
            (
                "rows",
                br#"[["- password", "hello"], ["-1", "hello"], ["--", "hello"]]"#,
                Hint::Json,
            ),
            (
                "eq",
                br#"[["--password=", "s3cretQv7"], "--password=", "s3cretQv7", "--password=s3cretQv7"]"#,
                Hint::Json,
            ),
            (
                "db",
                br#"["mysql", "--db", "password", "s3cretQv7", "--db password", "s3cretQv7"]"#,
                Hint::Json,
            ),
            ("cols", br#"["password", "username"]"#, Hint::Json),
            (
                "win",
                br#"["New-Thing", "-Passw", "s3cretQv7", "/password", "s3cretQv7", "\u2013password", "s3cretQv7", "-Password:", "s3cretQv7", "/tmp", "hello"]"#,
                Hint::Json,
            ),
        ],
        &[
            ("/db/2", "password".into()),
            ("/db/3", mask.into()),
            ("/db/5", mask.into()),
            ("/cols/1", "username".into()),
            ("/win/2", mask.into()),
            ("/win/4", mask.into()),
            ("/win/6", mask.into()),
            ("/win/8", mask.into()),
            ("/win/10", "hello".into()),
            ("/tls/0/1", mask.into()),
            ("/api/0/1", mask.into()),
            ("/api/1/1", mask.into()),
            ("/args/1", mask.into()),
            ("/args/2/1", mask.into()),
            ("/steps/1", mask.into()),
            ("/steps/3", "hello".into()),
            ("/rows/0/1", mask.into()),
            ("/eq/0/1", mask.into()),
            ("/eq/2", mask.into()),
            ("/rows/1/1", "hello".into()),
            ("/rows/2/1", "hello".into()),
        ],
    )]);
    assert_any_order(&[
        (
            r#"{"tls":[["--key","s3cretQv7"]],"note":"hello"}"#,
            &[("/tls/0/1", mask.into())],
        ),
        (
            r#"{"note":"hello","tls":[["--key","s3cretQv7"]]}"#,
            &[("/tls/0/1", mask.into())],
        ),
        (
            r#"{"api":[["--key",{"v":"s3cretQv7"}]],"note":"hello"}"#,
            &[("/api/0/1", mask.into())],
        ),
        (
            r#"{"note":"hello","api":[["--key",87654321]]}"#,
            &[("/api/0/1", mask.into())],
        ),
        (
            r#"{"steps":["- reset password",{"status":"ok"}],"note":"hello"}"#,
            &[("/steps/1", mask.into())],
        ),
        (
            r#"{"note":"hello","steps":["- reset password",{"status":"ok"}]}"#,
            &[("/steps/1", mask.into())],
        ),
        (
            r#"{"note":"hello","steps":["-- then set your password","hello"]}"#,
            &[("/steps/1", mask.into())],
        ),
        (
            r#"{"steps":["-- then set your password","hello"],"note":"hello"}"#,
            &[("/steps/1", mask.into())],
        ),
        (
            r#"{"note":"hello","rows":[["- password","hello"]]}"#,
            &[("/rows/0/1", mask.into())],
        ),
        (
            r#"{"rows":[["- password","hello"]],"note":"hello"}"#,
            &[("/rows/0/1", mask.into())],
        ),
        (
            r#"{"eq":[["--password=","s3cretQv7"]],"note":"hello"}"#,
            &[("/eq/0/1", mask.into())],
        ),
        (
            r#"{"note":"hello","eq":["--password=","s3cretQv7"]}"#,
            &[("/eq/1", mask.into())],
        ),
        (
            r#"{"note":"hello","rows":[["-1","hello"],["--","hello"]]}"#,
            &[("/rows/0/1", "hello".into()), ("/rows/1/1", "hello".into())],
        ),
    ]);
}

/// A flag in a list holding a flag names the item after it as
/// `scrub_argument_with` reads it.
#[cfg(feature = "scrub-json")]
#[test]
fn a_flag_names_its_argument_alike_in_a_list_and_a_command_line() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut wrong = Vec::new();
    for (flag, masked) in [
        ("--password", true),
        ("-Passw", true),
        ("/password", true),
        ("\u{2013}password", true),
        ("-Password:", true),
        ("--password=", true),
        ("- reset password", true),
        ("--db password", true),
        ("password", true),
        ("/a/password", true),
        ("-1", false),
        ("--", false),
        ("/tmp", false),
        ("--card", false),
        ("bad password for bob", false),
        ("password=", true),
        ("/password:x", false),
    ] {
        let argument = s
            .scrub_argument_with(Some(flag), b"hello", &mut scratch, &mut report)
            .is_some();
        let mut record = serde_json::json!({ "argv": ["tool", "-v", flag, "hello"] });
        s.scrub_value_with(&mut record, &mut scratch, &mut report);
        let walked = record["argv"][3] != "hello";
        if (argument, walked) != (masked, masked) {
            wrong.push(format!("{flag}: argument {argument}, record {walked}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// curl's `-u`, `--user`, `-U` and `--proxy-user` name a `user:password`
/// whose password alone masks, as an argument and in an argv list running
/// curl, there glued too. A user with no `:` stays, and so does another
/// program's list.
#[cfg(feature = "scrub-json")]
#[test]
fn a_curl_user_flag_masks_the_password_after_the_colon() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let m = CREDENTIAL_MASK;
    let mut argument = |flag: Option<&str>, value: &str| {
        s.scrub_argument_with(flag, value.as_bytes(), &mut scratch, &mut report)
            .map(|v| String::from_utf8(v).unwrap())
    };
    for (flag, value, want) in [
        (Some("-u"), "admin:hunter2xyz", Some(format!("admin:{m}"))),
        (
            Some("--user"),
            "admin:hunter2xyz",
            Some(format!("admin:{m}")),
        ),
        (Some("-U"), "proxy:hunter2xyz", Some(format!("proxy:{m}"))),
        (Some("--proxy-user"), "p:hunter2xyz", Some(format!("p:{m}"))),
        (
            None,
            "--user=admin:hunter2xyz",
            Some(format!("--user=admin:{m}")),
        ),
        (Some("-u"), "root", None),
        (Some("-u"), "admin:", None),
        // A glued flag is a PowerShell `-Name:value` pair outside a curl list.
        (None, "-Uri:https://x.example/a", None),
        (None, "-UserAgent:Mozilla/5.0", None),
    ] {
        assert_eq!(argument(flag, value), want, "{flag:?} {value}");
    }
    let mut wrong = Vec::new();
    for (argv, want) in [
        (
            serde_json::json!(["curl", "-u", "admin:hunter2xyz", "https://x.example"]),
            serde_json::json!(["curl", "-u", format!("admin:{m}"), "https://x.example"]),
        ),
        (
            serde_json::json!(["/usr/bin/curl", "--proxy-user", "p:hunter2xyz", "-s"]),
            serde_json::json!(["/usr/bin/curl", "--proxy-user", format!("p:{m}"), "-s"]),
        ),
        (
            serde_json::json!(["mysql", "-u", "root", "db"]),
            serde_json::json!(["mysql", "-u", "root", "db"]),
        ),
        (
            serde_json::json!(["docker", "run", "-u", "1000:1000", "img"]),
            serde_json::json!(["docker", "run", "-u", "1000:1000", "img"]),
        ),
        (
            serde_json::json!(["curl", "--user=admin:hunter2xyz", "https://x.example"]),
            serde_json::json!(["curl", format!("--user=admin:{m}"), "https://x.example"]),
        ),
        (
            serde_json::json!(["curl", "--proxy-user=p:hunter2xyz"]),
            serde_json::json!(["curl", format!("--proxy-user=p:{m}")]),
        ),
        (
            serde_json::json!(["curl", "-uadmin:hunter2xyz", "-Up:hunter2xyz"]),
            serde_json::json!(["curl", format!("-uadmin:{m}"), format!("-Up:{m}")]),
        ),
        (
            serde_json::json!(["env", "A=1", "curl", "-u", "admin:hunter2xyz"]),
            serde_json::json!(["env", "A=1", "curl", "-u", format!("admin:{m}")]),
        ),
        (
            serde_json::json!(["mysql", "-uroot:x1", "db"]),
            serde_json::json!(["mysql", "-uroot:x1", "db"]),
        ),
        // PowerShell's curl alias takes its web parameters as `-Name:value`.
        (
            serde_json::json!(["curl", "-Uri:https://x.example/a", "-UseBasicParsing:$true"]),
            serde_json::json!(["curl", "-Uri:https://x.example/a", "-UseBasicParsing:$true"]),
        ),
        (
            serde_json::json!([
                "pwsh",
                "-Command",
                "curl",
                "-URI:HTTPS://x.example/a",
                "-UseBasicParsing:$False",
                "-Uri:https://hunter2xyz",
            ]),
            serde_json::json!([
                "pwsh",
                "-Command",
                "curl",
                "-URI:HTTPS://x.example/a",
                "-UseBasicParsing:$False",
                "-Uri:https://hunter2xyz",
            ]),
        ),
        // A web parameter's name with a value of another form is curl's `-u` and a password.
        (
            serde_json::json!([
                "curl",
                "-uri:hunter2xyz",
                "-UseBasicParsing:hunter2xyz",
                "-Uri:ftp:/hunter2xyz",
            ]),
            serde_json::json!([
                "curl",
                format!("-uri:{m}"),
                format!("-UseBasicParsing:{m}"),
                format!("-Uri:{m}"),
            ]),
        ),
        // -UserAgent and -UnixSocket take free text, so any value may be a password.
        (
            serde_json::json!([
                "curl",
                "-useragent:secret/part",
                "-UserAgent:Mozilla/5.0",
                "-unixsocket:/secret",
                "-unixsocket:C:\\secret",
                "-unixsocket:hunter2xyz",
            ]),
            serde_json::json!([
                "curl",
                format!("-useragent:{m}"),
                format!("-UserAgent:{m}"),
                format!("-unixsocket:{m}"),
                format!("-unixsocket:{m}"),
                format!("-unixsocket:{m}"),
            ]),
        ),
    ] {
        // Scoped to the list, the password still masks.
        let only = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| rules.policy().only_fields(["argv"]).build())
            .unwrap();
        for s in [&s, &only] {
            let mut record = serde_json::json!({ "argv": argv });
            let (mut scratch, mut report) = (s.scratch(), s.report());
            s.scrub_value_with(&mut record, &mut scratch, &mut report);
            if record["argv"] != want {
                wrong.push(record["argv"].to_string());
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A record's list holding a switch with its value, whatever the switch is
/// called, reads as a command line, so a bare credential word names the item
/// after it. A `/` switch does only under a credential name.
#[cfg(feature = "scrub-json")]
#[test]
fn a_switch_holding_its_value_makes_a_record_list_a_command_line() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (flag, masked) in [
        ("--db", true),
        ("--password=abc", true),
        ("--token=abc", true),
        ("--api-key=abc", true),
        ("--env=my_secret", true),
        ("-Dmode=fast", true),
        ("/token:abc", true),
        ("/a:b", false),
        ("--=x", false),
        ("tool", false),
    ] {
        let mut record = serde_json::json!({"argv": ["tool", flag, "secret", "hunter2"]});
        s.scrub_value_with(&mut record, &mut scratch, &mut report);
        assert_eq!(
            !record.to_string().contains("hunter2"),
            masked,
            "{flag}: {record}"
        );
    }
}

/// A rule with no keyword whose match runs from a name into its value masks
/// a field of that name as it masks the text.
#[test]
fn a_rule_with_no_keyword_masks_the_field_its_match_names() {
    let toml = "[[rules]]\nid = \"svc\"\nregex = '''svc_badge=([A-Z0-9]{20})'''\n";
    let rules = ScrubRules::new(&RuleConfig::from_toml(toml).unwrap()).unwrap();
    let value = b"ABCDEFGHIJ0123456789";
    for layers in [Layers::SECRET, Layers::ALL] {
        let s = rules.policy().layers(layers).build().unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let line = [b"svc_badge=".as_slice(), value].concat();
        let text = s.scrub_text_with(&line, &mut scratch, &mut report);
        assert!(text.is_some(), "{layers:?}: text");
        for (path, masked) in [
            (&["svc_badge"][..], true),
            (&["svc", "badge"], true),
            (&["other"], false),
        ] {
            let field = s.scrub_field_with(path, value, &mut scratch, &mut report);
            assert_eq!(field.is_some(), masked, "{layers:?}: {path:?}");
        }
    }
}

/// A keyword that runs across two keys of a path, as `co_api_key` does in
/// `co` then `api_key`, masks the value as the one key does.
#[test]
fn a_keyword_across_two_path_keys_masks_the_value() {
    let config = RuleConfig::bundled().unwrap();
    let rules = ScrubRules::builder()
        .only_rules(["cohere-api-token"])
        .build(&config)
        .unwrap();
    let s = rules.policy().layers(Layers::SECRET).build().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let token = b"Xk9mQ2vR7tL4pW8nZ3jB6cF1hY5sD0gA2eK7uN9q";
    for path in [
        &["co_api_key"][..],
        &["co", "api_key"],
        &["x", "co_api_key"],
        &["x", "co", "api_key"],
    ] {
        let field = s.scrub_field_with(path, token, &mut scratch, &mut report);
        assert!(field.is_some(), "{path:?}");
    }
}

/// A token a hashing scrub wrote stays as it is when scrubbed again, as a
/// field and as text.
#[test]
fn a_hashed_token_is_not_hashed_again() {
    let key = HashKey::new(b"fleet-key-sixteen".to_vec()).unwrap();
    let rules = ScrubRules::bundled().unwrap();
    let s = rules
        .policy()
        .redaction(Redaction::Hash(key))
        .build()
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let first = s
        .scrub_field_with(&["password"], b"hunter2", &mut scratch, &mut report)
        .unwrap();
    assert!(first.starts_with(b"[CREDENTIAL_FIELD_"), "{first:?}");
    let again = s.scrub_field_with(&["password"], &first, &mut scratch, &mut report);
    assert_eq!(again, None);
    let once = s
        .scrub_text_with(br#"{"password":"hunter2"}"#, &mut scratch, &mut report)
        .unwrap();
    assert_eq!(
        s.scrub_text_with(&once, &mut scratch, &mut report),
        None,
        "{}",
        String::from_utf8_lossy(&once)
    );
}

/// A name of many words, beside text the log fingerprints exempt, costs time
/// in step with its length.
#[test]
fn a_long_underscored_name_scrubs_in_linear_time() {
    let s = Scrubber::bundled().unwrap();
    scrubs_in_linear_time(&s, |n| {
        format!(
            "cipher chacha20-poly1305@openssh.com user=bob pas_{}",
            "a_".repeat(8 * n)
        )
    });
}

/// curl's password and a Secret's data mask whatever the credential terms,
/// and only an exception on their own path keeps them.
#[cfg(feature = "scrub-json")]
#[test]
fn a_curl_password_and_secret_data_mask_whatever_the_terms() {
    let m = CREDENTIAL_MASK;
    let record = serde_json::json!({
        "kind": "Secret",
        "data": {"token": "aHVudGVyMg=="},
        "argv": ["curl", "-u", "admin:hunter2xyz"],
    });
    let masked = serde_json::json!({
        "kind": "Secret",
        "data": {"token": m},
        "argv": ["curl", "-u", format!("admin:{m}")],
    });
    let none: &[&str] = &[];
    for (terms, except, want) in [
        (Some(none), none, &masked),
        (Some(&["tenant"][..]), none, &masked),
        (None, &["data.password", "password"][..], &masked),
        (None, &["data.token", "argv"][..], &record),
    ] {
        let s = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| {
                let b = rules.policy().except_fields(except.iter().copied());
                match terms {
                    Some(t) => b.credential_terms(
                        field::CredentialMatcher::new(t.iter().copied()).unwrap(),
                    ),
                    None => b,
                }
                .build()
            })
            .unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut got = record.clone();
        s.scrub_value_with(&mut got, &mut scratch, &mut report);
        assert_eq!(&got, want, "{terms:?} {except:?}");
        if want == &masked {
            let out =
                s.scrub_argument_with(Some("-u"), b"admin:hunter2xyz", &mut scratch, &mut report);
            assert_eq!(
                out,
                Some(format!("admin:{m}").into_bytes()),
                "{terms:?} {except:?}"
            );
        }
    }
    // Every row below that goes wrong, so one run shows them all.
    let mut wrong = Vec::new();
    // A member of a Secret's data masks under a scope below it, as it does whole.
    let nested = serde_json::json!({
        "kind": "Secret",
        "data": {"tls": {"crt": "Y2VydA=="}, "host": "ZGI="},
    });
    for (only, want) in [
        (
            &["data.tls.crt"][..],
            serde_json::json!({"kind": "Secret", "data": {"tls": {"crt": m}, "host": "ZGI="}}),
        ),
        (
            &["data.tls"],
            serde_json::json!({"kind": "Secret", "data": {"tls": m, "host": "ZGI="}}),
        ),
        (
            &["data"],
            serde_json::json!({"kind": "Secret", "data": {"tls": m, "host": m}}),
        ),
    ] {
        let s = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| rules.policy().only_fields(only.iter().copied()).build())
            .unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut got = nested.clone();
        s.scrub_value_with(&mut got, &mut scratch, &mut report);
        if got != want {
            wrong.push(format!("{only:?}: {got}"));
        }
    }
    // With the FIELD layer off or observed, a Secret's data scrubs as a
    // ConfigMap's does, its names read and its numbers kept, and an observed
    // Secret counts each member once.
    let data = serde_json::json!({
        "auth": "Basic dXNlcjpodW50ZXIyeHl6",
        "api_key": concat!("Zq0b1cdeZq00", "a0a0Xk9Wv"),
        "n": 4_111_111_111_111_111_u64,
    });
    let rules = ScrubRules::bundled().unwrap();
    for (how, policy, observed) in [
        (
            "off",
            rules
                .policy()
                .layers(Layers::SECRET.with(Layers::PII).with(Layers::TEXT)),
            0,
        ),
        ("observed", rules.policy().observe_rules([FIELD_RULE]), 3),
    ] {
        let s = policy.build().unwrap();
        let mut got = Vec::new();
        for kind in ["Secret", "ConfigMap"] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut record = serde_json::json!({"kind": kind, "data": data});
            s.scrub_value_with(&mut record, &mut scratch, &mut report);
            got.push((
                record["data"].clone(),
                report.count(FIELD_RULE, FindKind::Observed),
            ));
        }
        assert_ne!(got[1].0["api_key"], data["api_key"], "{how}");
        if got[0].0 != got[1].0 || got[0].1 != observed {
            wrong.push(format!(
                "{how}: Secret {} observed {}, ConfigMap {}",
                got[0].0, got[0].1, got[1].0
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A Kubernetes Secret masks every member of its `data` and `stringData`, a
/// `ConfigMap` none, and a name/value pair masks in JSON, from every source.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_kubernetes_secret_masks_its_data_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let mask = CREDENTIAL_MASK;
    assert_every_source(&[(
        "a Kubernetes Secret's data is every value, and a ConfigMap's none",
        &[
            (
                "items",
                br#"[{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db"},
                          "type": "Opaque", "data": {"username": "YWRtaW4=", "host": "ZGI="},
                          "stringData": {"url": "postgres://db"}},
                         {"kind": "Secret", "data": {"token": "aHVudGVyMg=="}},
                         {"kind": "ConfigMap", "data": {"host": "db", "port": "5432"}}]"#,
                Hint::Json,
            ),
            (
                "Environment",
                br#"[{"Name": "DB_PASSWORD", "Value": "hunter2Zx9"}]"#,
                Hint::Json,
            ),
        ],
        &[
            (
                "/items",
                serde_json::json!([
                    {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db"},
                     "type": "Opaque", "data": {"username": mask, "host": mask},
                     "stringData": {"url": mask}},
                    {"kind": "Secret", "data": {"token": mask}},
                    {"kind": "ConfigMap", "data": {"host": "db", "port": "5432"}}
                ]),
            ),
            (
                "/Environment",
                serde_json::json!([{"Name": "DB_PASSWORD", "Value": mask}]),
            ),
        ],
    )]);
    // A Secret's data masks under credential terms that leave out "secret".
    let terms = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| {
            rules
                .policy()
                .credential_terms(field::CredentialMatcher::new(["password"]).unwrap())
                .build()
        })
        .unwrap();
    assert_every_source_by(
        &terms,
        &[(
            "a Secret's data under custom terms",
            &[(
                "items",
                br#"[{"kind": "Secret", "data": {"token": "aHVudGVyMg=="}}]"#,
                Hint::Json,
            )],
            &[(
                "/items",
                serde_json::json!([{"kind": "Secret", "data": {"token": mask}}]),
            )],
        )],
    );
}

/// A credential pair holding its value reads a list as a command line, and a
/// bare `password=` names the item after it with no other flag in the list.
#[cfg(feature = "scrub-json")]
#[test]
fn a_list_with_only_a_pair_or_a_bare_separator_masks_the_password() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for argv in [
        serde_json::json!(["tool", "/password:x", "password", "hunter2"]),
        serde_json::json!(["sc.exe", "config", "svc", "password=", "hunter2"]),
    ] {
        let mut record = serde_json::json!({ "argv": argv });
        s.scrub_value_with(&mut record, &mut scratch, &mut report);
        assert!(!record.to_string().contains("hunter2"), "{record}");
    }
}

/// Any flag names its argument, so a number after `--card`, `--pan` or
/// `--creditcard` gets the card check's key context, under the default policy
/// and a PII-only one. `--creditcard` is a credential name too, so the default
/// policy masks its argument as a credential. A flag that is neither keeps
/// its number.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_flag_gives_its_argument_pii_context() {
    use crate::sub::scrub::parse::Hint;

    let pii_only = ScrubRules::builder()
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().layers(Layers::PII).build())
        .unwrap();
    let default = Scrubber::new(&RuleConfig::default()).unwrap();
    let flat = r#"["--card", 4111111111111111, "--pan", 5555555555554444, "--creditcard", 4012888888881881,
        "--card", 4111111111111112, "--verbose", 4111111111111111, "--password", "s3cretQv7"]"#;
    let nested = r#"[["--card", 4111111111111111], ["--pan", 5555555555554444], ["--creditcard", 4012888888881881],
        ["--card", 4111111111111112], ["--verbose", 4111111111111111], ["--password", "s3cretQv7"]]"#;
    for (s, named, password) in [
        (&default, "[CREDENTIAL_FIELD_REDACTED]", CREDENTIAL_MASK),
        (&pii_only, "[CREDIT_CARD_REDACTED]", "s3cretQv7"),
    ] {
        let want = serde_json::json!([
            "[CREDIT_CARD_REDACTED]",
            "[CREDIT_CARD_REDACTED]",
            named,
            4_111_111_111_111_112_u64,
            4_111_111_111_111_111_u64,
            password
        ]);
        let checks: Vec<(String, serde_json::Value)> = (0..6)
            .flat_map(|i| {
                [
                    (format!("/args/{}", 2 * i + 1), want[i].clone()),
                    (format!("/opts/{i}/1"), want[i].clone()),
                ]
            })
            .collect();
        let checks: Vec<(&str, serde_json::Value)> = checks
            .iter()
            .map(|(p, v)| (p.as_str(), v.clone()))
            .collect();
        assert_every_source_by(
            s,
            &[(
                "flags in a flat list and in pairs",
                &[
                    ("args", flat.as_bytes(), Hint::Json),
                    ("opts", nested.as_bytes(), Hint::Json),
                ],
                &checks,
            )],
        );
        let first = format!(r#"{{"args":{flat},"opts":{nested}}}"#);
        let second = format!(r#"{{"opts":{nested},"args":{flat}}}"#);
        assert_any_order_by(s, &[(&first, &checks), (&second, &checks)]);
    }
}

/// A list or object a flag or a sibling names gives every value below it,
/// however deep, that name as PII context, under the default policy and a
/// PII-only one. A name that is a credential's masks the container whole
/// under the default policy, and one that is neither keeps its numbers.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_named_container_gives_its_values_pii_context() {
    use crate::sub::scrub::parse::Hint;

    let card = "[CREDIT_CARD_REDACTED]";
    let pii_only = ScrubRules::builder()
        .build(&RuleConfig::default())
        .and_then(|rules| rules.policy().layers(Layers::PII).build())
        .unwrap();
    let default = Scrubber::new(&RuleConfig::default()).unwrap();
    let args = r#"["--card", [4111111111111111, 4111111111111112],
        "--pan", {"n": 5555555555554444, "m": {"k": [5555555555554444]}}, "--creditcard", [[4012888888881881]],
        "--verbose", [4111111111111111], "--password", {"v": "s3cretQv7"}]"#;
    let opts = r#"[["--pan", [5555555555554444]], ["--verbose", {"n": 4111111111111111}]]"#;
    let env = r#"[{"name": "card", "value": [4111111111111111, 4111111111111112]},
        {"value": {"n": [5555555555554444]}, "name": "pan"}, {"name": "creditcard", "value": [4012888888881881]},
        {"name": "note", "value": [4111111111111111]}, {"name": "password", "value": {"a": "s3cretQv7"}},
        {"name": "card", "displayName": "Visa", "value": [4111111111111111]}]"#;
    let mask = || serde_json::Value::from(CREDENTIAL_MASK);
    for (s, named_list, named_value, password, secret) in [
        (&default, mask(), mask(), mask(), mask()),
        (
            &pii_only,
            serde_json::json!([[card]]),
            serde_json::json!([card]),
            serde_json::json!({"v": "s3cretQv7"}),
            serde_json::json!({"a": "s3cretQv7"}),
        ),
    ] {
        // A Luhn-valid card number, then one that isn't.
        let (luhn, not_luhn) = (4_111_111_111_111_111_u64, 4_111_111_111_111_112_u64);
        let checks: Vec<(&str, serde_json::Value)> = vec![
            ("/args/1", serde_json::json!([card, not_luhn])),
            (
                "/args/3",
                serde_json::json!({"n": card, "m": {"k": [card]}}),
            ),
            ("/args/5", named_list),
            ("/args/7", serde_json::json!([luhn])),
            ("/args/9", password),
            ("/opts/0/1", serde_json::json!([card])),
            ("/opts/1/1", serde_json::json!({"n": luhn})),
            ("/env/0/value", serde_json::json!([card, not_luhn])),
            ("/env/1/value", serde_json::json!({"n": [card]})),
            ("/env/2/value", named_value),
            ("/env/3/value", serde_json::json!([luhn])),
            ("/env/4/value", secret),
            ("/env/5/value", serde_json::json!([card])),
        ];
        assert_every_source_by(
            s,
            &[(
                "named lists and objects",
                &[
                    ("args", args.as_bytes(), Hint::Json),
                    ("opts", opts.as_bytes(), Hint::Json),
                    ("env", env.as_bytes(), Hint::Json),
                ],
                &checks,
            )],
        );
        let first = format!(r#"{{"args":{args},"opts":{opts},"env":{env}}}"#);
        let second = format!(r#"{{"env":{env},"opts":{opts},"args":{args}}}"#);
        assert_any_order_by(s, &[(&first, &checks), (&second, &checks)]);
    }
}

/// A scrubber running `layers`, scoped to `only` unless it is empty, with
/// `except` excepted.
#[cfg(feature = "scrub-json")]
fn policy_of(layers: Layers, only: &[&str], except: &[&str]) -> Scrubber {
    ScrubRules::builder()
        .build(&RuleConfig::default())
        .and_then(|rules| {
            let b = rules.policy().layers(layers);
            let b = if only.is_empty() {
                b
            } else {
                b.only_fields(only)
            };
            b.except_fields(except).build()
        })
        .unwrap()
}

/// A `[name, value]` pair's name names its value for the FIELD layer and
/// the PII checks, never its path: scope and exceptions read the record's
/// own keys under every policy, so turning on a layer never unmasks a value.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_pair_keeps_its_record_path() {
    use crate::sub::scrub::parse::Hint;

    let policy = policy_of;
    let (mask, card) = (CREDENTIAL_MASK, "[CREDIT_CARD_REDACTED]");
    let args = r#"[["creditcard", {"n": 4111111111111111}], ["creditcard", 4111111111111111], ["password", "s3cretQv7"]]"#;
    let number = || serde_json::Value::from(4_111_111_111_111_111_u64);
    let cases: [(_, Vec<(&str, serde_json::Value)>); 5] = [
        (
            policy(Layers::ALL, &[], &[]),
            vec![
                ("/args/0/1", mask.into()),
                ("/args/1/1", mask.into()),
                ("/args/2/1", mask.into()),
            ],
        ),
        // `creditcard` names the object above the scope, so `n` in scope is
        // masked as a credential.
        (
            policy(Layers::ALL, &["args.n"], &[]),
            vec![("/args/0/1/n", mask.into()), ("/args/1/1", number())],
        ),
        (
            policy(Layers::PII, &[], &[]),
            vec![
                ("/args/0/1/n", card.into()),
                ("/args/1/1", card.into()),
                ("/args/2/1", "s3cretQv7".into()),
            ],
        ),
        (
            policy(Layers::PII, &["args.n"], &[]),
            vec![("/args/0/1/n", card.into())],
        ),
        (
            policy(Layers::ALL, &[], &["args"]),
            vec![("/args/1/1", number()), ("/args/2/1", "s3cretQv7".into())],
        ),
    ];
    let first = format!(r#"{{"args":{args},"note":"hello"}}"#);
    let second = format!(r#"{{"note":"hello","args":{args}}}"#);
    for (s, checks) in &cases {
        let rows: &[SourceRow<'_>] = &[("args", args.as_bytes(), Hint::Json)];
        assert_every_source_by(s, &[("pairs in a list", rows, checks)]);
        assert_any_order_by(s, &[(&first, checks), (&second, checks)]);
    }
    // A made-up WAF record's header pairs, scoped to and excepting the value's own path.
    let waf = include_str!(
        "../../../../../../crates/grippo-bench/benches/instr/fixtures/logtriage/samples/aws-waf/benign/aws_waf_normal.json"
    );
    let line = waf.lines().nth(1).unwrap();
    let auth = "/httpRequest/headers/3/value";
    let bearer = "Bearer eyJhbGciOiJSUzI1NiJ9...";
    let value = "httpRequest.headers.value";
    for (s, want) in [
        (policy(Layers::ALL, &[], &[]), mask),
        (policy(Layers::ALL, &[value], &[]), mask),
        (policy(Layers::ALL, &[], &[value]), bearer),
    ] {
        assert_any_order_by(&s, &[(line, &[(auth, want.into())])]);
    }
}

/// A sibling's name adds credential meaning to a value and never takes the
/// record's away, for a list or object and a string alike. An exception
/// below a credential list or object keeps what it names, every other value
/// below is masked, and a list or object below with no exception under it is
/// masked whole.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_credential_container_keeps_its_name_and_its_exceptions() {
    use crate::sub::scrub::parse::Hint;
    use serde_json::json;

    let mask = CREDENTIAL_MASK;
    let secret = r#"{"public":"keep-me","secret":"sampleSecret42"}"#;
    let nested = r#"{"a":"x","b":{"c":"y","d":[1,2]},"e":[{"f":"z"}],"n":5}"#;
    // A record field, its JSON, the exceptions and the field as scrubbed.
    let cases: [(&str, String, &[&str], serde_json::Value); 12] = [
        (
            "headers",
            r#"[{"name":"X-Custom","value":{"literal":"sampleSecret42"}}]"#.into(),
            &[],
            json!([{"name": "X-Custom", "value": mask}]),
        ),
        // A header keyed by its name is a header, whatever its name ends in.
        (
            "headers",
            r#"{"X-Client-Name":"sampleSecret42","Host":"example.com"}"#.into(),
            &[],
            json!({"X-Client-Name": mask, "Host": mask}),
        ),
        (
            "headers",
            r#"[{"headerName":"X-Custom","headerValue":"sampleSecret42"}]"#.into(),
            &[],
            json!([{"headerName": "X-Custom", "headerValue": mask}]),
        ),
        (
            "headers",
            r#"[{"name":"X-Custom","value":"sampleSecret42"}]"#.into(),
            &[],
            json!([{"name": "X-Custom", "value": mask}]),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{secret}}}"#),
            &["pair.value.public"],
            json!({"name": "password", "value": {"public": "keep-me", "secret": mask}}),
        ),
        (
            "password",
            r#"{"a":"x","b":"y"}"#.into(),
            &["password.a"],
            json!({"a": "x", "b": mask}),
        ),
        (
            "password",
            nested.into(),
            &["password.b.c"],
            json!({"a": mask, "b": {"c": "y", "d": mask}, "e": mask, "n": mask}),
        ),
        (
            "password",
            nested.into(),
            &["password.e.f", "password.b.*"],
            json!({"a": mask, "b": {"c": "y", "d": [1, 2]}, "e": [{"f": "z"}], "n": mask}),
        ),
        // An exception on a pair's name keeps its value in every pair layout.
        (
            "headers",
            r#"[["host","example.com"],["x-custom","sampleSecret42"]]"#.into(),
            &["headers.x-custom"],
            json!([["host", mask], ["x-custom", "sampleSecret42"]]),
        ),
        (
            "request_headers",
            r#"[{"name":"X-Custom","val":"sampleSecret42"}]"#.into(),
            &["request_headers.X-Custom"],
            json!([{"name": "X-Custom", "val": "sampleSecret42"}]),
        ),
        (
            "parameters",
            r#"[{"ParameterKey":"DBPassword","ParameterValue":"sampleSecret42"}]"#.into(),
            &["parameters.DBPassword"],
            json!([{"ParameterKey": "DBPassword", "ParameterValue": "sampleSecret42"}]),
        ),
        (
            "env",
            r#"[{"name":"DB_PASSWORD","key":"db","value":"sampleSecret42"}]"#.into(),
            &["env.DB_PASSWORD"],
            json!([{"name": "DB_PASSWORD", "key": "db", "value": "sampleSecret42"}]),
        ),
    ];
    for &(field, ref text, except, ref want) in &cases {
        let s = policy_of(Layers::ALL, &[], except);
        let pointer = format!("/{field}");
        let checks = [(pointer.as_str(), want.clone())];
        let rows: &[SourceRow<'_>] = &[(field, text.as_bytes(), Hint::Json)];
        assert_every_source_by(&s, &[(field, rows, &checks)]);
        let first = format!(r#"{{"{field}":{text},"note":"hello"}}"#);
        let second = format!(r#"{{"note":"hello","{field}":{text}}}"#);
        let whole = [("", json!({ field: want, "note": "hello" }))];
        assert_any_order_by(&s, &[(&first, &whole), (&second, &whole)]);
    }
    // The pair at the record's root, in both orders.
    let s = policy_of(Layers::ALL, &[], &["value.public"]);
    let want = [(
        "",
        json!({"name": "password", "value": {"public": "keep-me", "secret": mask}}),
    )];
    let first = format!(r#"{{"name":"password","value":{secret}}}"#);
    let second = format!(r#"{{"value":{secret},"name":"password"}}"#);
    assert_any_order_by(&s, &[(&first, &want), (&second, &want)]);
    // A credential name above the scope masks what is in scope below it.
    let above = r#"{"password":{"a":"hunter2Zx9q","b":"x"}}"#;
    let plain = r#"{"config":{"a":"us-east-1"}}"#;
    let held = json!({"a": mask, "b": "x"});
    for (only, except, text, pointer, want) in [
        (
            &["password.*"][..],
            &[][..],
            above,
            "/password",
            json!({"a": mask, "b": mask}),
        ),
        (&["password.a"], &[], above, "/password", held.clone()),
        (&["password.*"], &["password.b"], above, "/password", held),
        (&["config.*"], &[], plain, "/config/a", json!("us-east-1")),
    ] {
        let s = policy_of(Layers::ALL, only, except);
        assert_any_order_by(&s, &[(text, &[(pointer, want)])]);
    }
    // A made-up WAF record's headers: a header the record names `value` under
    // `headers` stays a credential whatever its sibling names it.
    let waf = include_str!(
        "../../../../../../crates/grippo-bench/benches/instr/fixtures/logtriage/samples/aws-waf/benign/aws_waf_normal.json"
    );
    let s = policy_of(Layers::ALL, &[], &[]);
    let checks: Vec<(String, serde_json::Value)> = (0..4)
        .map(|h| (format!("/httpRequest/headers/{h}/value"), mask.into()))
        .collect();
    let checks: Vec<(&str, serde_json::Value)> = checks
        .iter()
        .map(|(p, v)| (p.as_str(), v.clone()))
        .collect();
    assert_any_order_by(&s, &[(waf.lines().next().unwrap(), &checks)]);
}

/// A record field, its JSON, the exceptions and the field as scrubbed.
#[cfg(feature = "scrub-json")]
type NamedRow<'r> = (&'r str, String, &'r [&'r str], serde_json::Value);

/// A pair at the record's root: its name, its value's JSON, the exceptions
/// and the value as scrubbed.
#[cfg(feature = "scrub-json")]
type RootPair<'r> = (&'r str, &'r str, &'r [&'r str], &'r serde_json::Value);

/// Checks each of `cases` from every source and beside another field in both
/// orders, and each of `roots` in both key orders.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
fn assert_named_rows(cases: &[NamedRow<'_>], roots: &[RootPair<'_>]) {
    use crate::sub::scrub::parse::Hint;
    use serde_json::json;

    for &(field, ref text, except, ref want) in cases {
        let s = policy_of(Layers::ALL, &[], except);
        let pointer = format!("/{field}");
        let checks = [(pointer.as_str(), want.clone())];
        let rows: &[SourceRow<'_>] = &[(field, text.as_bytes(), Hint::Json)];
        assert_every_source_by(&s, &[(field, rows, &checks)]);
        let first = format!(r#"{{"{field}":{text},"note":"hello"}}"#);
        let second = format!(r#"{{"note":"hello","{field}":{text}}}"#);
        let whole = [("", json!({ field: want, "note": "hello" }))];
        assert_any_order_by(&s, &[(&first, &whole), (&second, &whole)]);
    }
    for &(name, value, except, kept) in roots {
        let s = policy_of(Layers::ALL, &[], except);
        let want = [("", json!({"name": name, "value": kept}))];
        let first = format!(r#"{{"name":"{name}","value":{value}}}"#);
        let second = format!(r#"{{"value":{value},"name":"{name}"}}"#);
        assert_any_order_by(&s, &[(&first, &want), (&second, &want)]);
    }
}

/// An exception reads every path the names above a value give it, each with
/// and without each name, below a list or object that is no credential too.
/// With no exception every credential below is masked as before.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn an_exception_reads_every_name_above_a_value() {
    use serde_json::json;

    let mask = CREDENTIAL_MASK;
    let keys = r#"{"api_key":"abc123","other":"x"}"#;
    let key_kept = json!({"api_key": "abc123", "other": mask});
    let plain_kept = json!({"api_key": "abc123", "other": "x"});
    let plain = json!({"api_key": mask, "other": "x"});
    let alias = format!(r#"{{"name":"alias","value":{keys}}}"#);
    let flag = format!(r#"["--alias",{keys}]"#);
    let two = format!(r#"{{"name":"password","value":{{"name":"alias","value":{keys}}}}}"#);
    let two_back = format!(r#"{{"value":{{"value":{keys},"name":"alias"}},"name":"password"}}"#);
    let two_kept = json!({"name": "password", "value": {"name": mask, "value": key_kept}});
    let between: &[&str] = &["pair.password.value.api_key"];
    let cases: [NamedRow<'_>; 9] = [
        (
            "pair",
            alias.clone(),
            &["pair.alias.api_key"],
            json!({"name": "alias", "value": plain_kept}),
        ),
        (
            "pair",
            format!(r#"{{"value":{keys},"name":"alias"}}"#),
            &["pair.alias.api_key"],
            json!({"name": "alias", "value": plain_kept}),
        ),
        ("pair", alias, &[], json!({"name": "alias", "value": plain})),
        (
            "args",
            flag.clone(),
            &["args.alias.api_key"],
            json!(["--alias", plain_kept]),
        ),
        ("args", flag, &[], json!(["--alias", plain])),
        ("pair", two.clone(), between, two_kept.clone()),
        ("pair", two_back, between, two_kept.clone()),
        ("pair", two.clone(), &["pair.value.alias.api_key"], two_kept),
        ("pair", two, &[], json!({"name": "password", "value": mask})),
    ];
    let roots: [RootPair<'_>; 2] = [
        ("alias", keys, &["alias.api_key"], &plain_kept),
        ("alias", keys, &[], &plain),
    ];
    assert_named_rows(&cases, &roots);
}

/// An exception below a credential list or object a sibling or a flag names
/// reads either path, the name's or the record's: the value it names is kept
/// and every other value below is masked.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn an_exception_below_a_named_container_reads_either_path() {
    use serde_json::json;

    let mask = CREDENTIAL_MASK;
    let inner = r#"{"public":"keep-me","secret":"sampleSecret42"}"#;
    let deep = r#"{"a":{"b":"keep-me","c":"x"},"d":"y"}"#;
    let keys = r#"{"api_key":"abc123","other":"x"}"#;
    let kept = json!({"public": "keep-me", "secret": mask});
    let key_kept = json!({"api_key": "abc123", "other": mask});
    let cases: [NamedRow<'_>; 14] = [
        (
            "pair",
            format!(r#"{{"name":"password","value":{inner}}}"#),
            &["pair.password.public"],
            json!({"name": "password", "value": kept}),
        ),
        (
            "pair",
            format!(r#"{{"value":{inner},"name":"password"}}"#),
            &["pair.password.public"],
            json!({"name": "password", "value": kept}),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{inner}}}"#),
            &["pair.value.public"],
            json!({"name": "password", "value": kept}),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{deep}}}"#),
            &["pair.password.a.b"],
            json!({"name": "password", "value": {"a": {"b": "keep-me", "c": mask}, "d": mask}}),
        ),
        (
            "args",
            format!(r#"["--password",{inner}]"#),
            &["args.password.public"],
            json!(["--password", kept]),
        ),
        (
            "args",
            format!(r#"["--password",{deep}]"#),
            &["args.password.a.b"],
            json!(["--password", {"a": {"b": "keep-me", "c": mask}, "d": mask}]),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{keys}}}"#),
            &["pair.password.api_key"],
            json!({"name": "password", "value": key_kept}),
        ),
        (
            "pair",
            format!(r#"{{"value":{keys},"name":"password"}}"#),
            &["pair.password.api_key"],
            json!({"name": "password", "value": key_kept}),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{keys}}}"#),
            &["pair.value.api_key"],
            json!({"name": "password", "value": key_kept}),
        ),
        (
            "password",
            format!(r#"{{"name":"alias","value":{inner}}}"#),
            &["password.alias.public"],
            json!({"name": mask, "value": kept}),
        ),
        (
            "password",
            format!(r#"{{"value":{inner},"name":"alias"}}"#),
            &["password.alias.public"],
            json!({"name": mask, "value": kept}),
        ),
        (
            "pair",
            format!(r#"{{"name":"password","value":{{"name":"alias","value":{inner}}}}}"#),
            &["pair.password.alias.public"],
            json!({"name": "password", "value": {"name": mask, "value": kept}}),
        ),
        (
            "pair",
            format!(r#"{{"value":{{"value":{inner},"name":"alias"}},"name":"password"}}"#),
            &["pair.password.alias.public"],
            json!({"name": "password", "value": {"name": mask, "value": kept}}),
        ),
        (
            "password",
            format!(r#"["--alias",{inner}]"#),
            &["password.alias.public"],
            json!([mask, kept]),
        ),
    ];
    let roots: [RootPair<'_>; 2] = [
        ("password", inner, &["password.public"], &kept),
        ("password", keys, &["password.api_key"], &key_kept),
    ];
    assert_named_rows(&cases, &roots);
}

/// An exception reaches a value through six nested renamed containers, by
/// every name and by a mix of names and keys, and through a renamed
/// container above `only_fields`. With no exception the value masks.
#[cfg(feature = "scrub-json")]
#[test]
fn an_exception_reads_any_depth_of_names_and_names_above_the_scope() {
    use serde_json::json;

    let mask = CREDENTIAL_MASK;
    let keys = json!({"api_key": "abc123", "other": "x"});
    let mut deep = keys.clone();
    for name in ["n6", "n5", "n4", "n3", "n2", "n1"] {
        deep = json!({"name": name, "value": deep});
    }
    let record = json!({ "pair": deep });
    let api_key = "/pair/value/value/value/value/value/value/api_key";
    for (except, want) in [
        (&["pair.n1.n2.n3.n4.n5.n6.api_key"][..], "abc123"),
        (&["pair.value.n2.value.n4.value.n6.api_key"], "abc123"),
        (&["pair.n1.value.n3.value.n5.value.api_key"], "abc123"),
        (
            &["pair.value.value.value.value.value.value.api_key"],
            "abc123",
        ),
        (&["pair.n1.n2.n3.n4.n5.n7.api_key"], mask),
        (&[], mask),
    ] {
        let s = policy_of(Layers::ALL, &[], except);
        let (got, _) = scrubbed_three_ways(&s, &record);
        assert_eq!(got.pointer(api_key), Some(&json!(want)), "{except:?}");
    }
    let record = json!({"pair": {"name": "alias", "value": {"conf": keys}}});
    for (except, want) in [
        (&["pair.alias.conf.api_key"][..], "abc123"),
        (&["pair.value.conf.api_key"], "abc123"),
        (&[], mask),
    ] {
        let s = policy_of(Layers::ALL, &["pair.value.conf"], except);
        let (got, _) = scrubbed_three_ways(&s, &record);
        assert_eq!(
            got.pointer("/pair/value/conf/api_key"),
            Some(&json!(want)),
            "{except:?}"
        );
    }
    // A named container below a credential one above the scope is masked
    // whole, whatever exception is set.
    let record = json!({"secret": {"pair": {"name": "alias", "value": {"conf": keys}}}});
    for except in [&["unrelated.path"][..], &[]] {
        let s = policy_of(Layers::ALL, &["secret.pair.value.conf"], except);
        let (got, _) = scrubbed_three_ways(&s, &record);
        assert_eq!(
            got.pointer("/secret/pair/value/conf"),
            Some(&json!(mask)),
            "{except:?}: {got}"
        );
    }
}

/// On AWS WAF records, whose request headers are name and value pairs, an
/// exception on a header's name or on its record path keeps the
/// `Authorization` value, in scope or not, and with none it masks.
#[cfg(feature = "scrub-json")]
#[test]
fn an_exception_reads_a_header_name() {
    let bytes = crate::sub::scrub::shared_tests::corpus::file_bytes(
        "logtriage",
        "samples/aws-waf/benign/aws_waf_normal.json",
    );
    let mut records = 0;
    for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let record: serde_json::Value = serde_json::from_slice(line).unwrap();
        let headers = record["httpRequest"]["headers"].as_array().unwrap();
        let Some(at) = headers.iter().position(|h| h["name"] == "Authorization") else {
            continue;
        };
        records += 1;
        let pointer = format!("/httpRequest/headers/{at}/value");
        let token = &headers[at]["value"];
        for (only, except, kept) in [
            (&[][..], &["httpRequest.headers.Authorization"][..], true),
            (&[], &["httpRequest.headers.value"], true),
            (
                &["httpRequest.headers"],
                &["httpRequest.headers.Authorization"],
                true,
            ),
            (&[], &[], false),
            (&["httpRequest.headers"], &[], false),
        ] {
            let s = policy_of(Layers::ALL, only, except);
            let (got, _) = scrubbed_three_ways(&s, &record);
            let value = got.pointer(&pointer).unwrap();
            assert_eq!(value == token, kept, "{only:?} {except:?}: {value}");
        }
    }
    assert!(records >= 2, "{records}");
}

/// Every value of a `headers` list masks, as `headers_value` names a
/// credential. An exception on a header's name keeps that header's value,
/// and one on the record path, `headers.value`, keeps them all.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn an_exception_on_a_headers_name_keeps_its_value() {
    use crate::sub::scrub::parse::Hint;
    use serde_json::{Value, json};

    let waf = include_str!(
        "../../../../../../crates/grippo-bench/benches/instr/fixtures/logtriage/samples/aws-waf/benign/aws_waf_normal.json"
    );
    let line = waf.lines().next().unwrap();
    let record: Value = serde_json::from_str(line).unwrap();
    let headers: Vec<(&str, &str)> = record["httpRequest"]["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| (h["name"].as_str().unwrap(), h["value"].as_str().unwrap()))
        .collect();
    let all = ["Host", "User-Agent", "Accept", "Authorization"];
    let cases: [(&[&str], &[&str]); 3] = [
        (&[], &[]),
        (
            &["httpRequest.headers.Host", "httpRequest.headers.User-Agent"],
            &["Host", "User-Agent"],
        ),
        (&["httpRequest.headers.value"], &all),
    ];
    let quoted = |s: &str| serde_json::to_string(s).unwrap();
    for (except, kept) in cases {
        let s = policy_of(Layers::ALL, &[], except);
        let want: Vec<Value> = headers
            .iter()
            .map(|&(name, value)| {
                let value = if kept.contains(&name) {
                    value
                } else {
                    CREDENTIAL_MASK
                };
                json!({"name": name, "value": value})
            })
            .collect();
        for value_first in [false, true] {
            let items: Vec<String> = headers
                .iter()
                .map(|&(name, value)| {
                    let (name, value) = (quoted(name), quoted(value));
                    if value_first {
                        format!(r#"{{"value":{value},"name":{name}}}"#)
                    } else {
                        format!(r#"{{"name":{name},"value":{value}}}"#)
                    }
                })
                .collect();
            let http = format!(r#"{{"headers":[{}]}}"#, items.join(","));
            let checks = [("/httpRequest/headers", Value::from(want.clone()))];
            let rows: &[SourceRow<'_>] = &[("httpRequest", http.as_bytes(), Hint::Json)];
            assert_every_source_by(&s, &[("headers", rows, &checks)]);
            let first = format!(r#"{{"httpRequest":{http},"note":"hello"}}"#);
            let second = format!(r#"{{"note":"hello","httpRequest":{http}}}"#);
            let whole = [(
                "",
                json!({"httpRequest": {"headers": want}, "note": "hello"}),
            )];
            assert_any_order_by(&s, &[(&first, &whole), (&second, &whole)]);
        }
        let checks: Vec<(String, Value)> = want
            .iter()
            .enumerate()
            .map(|(h, w)| {
                (
                    format!("/httpRequest/headers/{h}/value"),
                    w["value"].clone(),
                )
            })
            .collect();
        let checks: Vec<(&str, Value)> = checks
            .iter()
            .map(|(p, v)| (p.as_str(), v.clone()))
            .collect();
        assert_any_order_by(&s, &[(line, &checks)]);
    }
}

/// A named container's name gives a value below it PII context when only
/// that value is in scope. Scope still reads the record's own keys, so a
/// value scope leaves out, or one below a container it leaves out, is kept.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_named_container_gives_context_to_a_value_in_scope() {
    use crate::sub::scrub::parse::Hint;

    let only = |fields: &[&str]| {
        ScrubRules::builder()
            .build(&RuleConfig::default())
            .and_then(|rules| rules.policy().only_fields(fields).build())
            .unwrap()
    };
    let (pan, card) = (5_555_555_555_554_444_u64, 4_111_111_111_111_111_u64);
    let value = r#"{"n": 5555555555554444}"#;
    let args = r#"["--card", {"c": 4111111111111111}]"#;
    let first =
        r#"{"name":"pan","value":{"n":5555555555554444},"args":["--card",{"c":4111111111111111}]}"#;
    let second =
        r#"{"args":["--card",{"c":4111111111111111}],"value":{"n":5555555555554444},"name":"pan"}"#;
    for (fields, n, c) in [
        (
            &["value.n", "args.c"][..],
            serde_json::json!("[CREDIT_CARD_REDACTED]"),
            serde_json::json!("[CREDIT_CARD_REDACTED]"),
        ),
        (&["value.m", "args.d"], pan.into(), card.into()),
        (&["other"], pan.into(), card.into()),
    ] {
        let s = only(fields);
        let checks = [("/value/n", n), ("/args/1/c", c)];
        assert_every_source_by(
            &s,
            &[(
                "a named container above the scope",
                &[
                    ("name", b"pan", Hint::Text),
                    ("value", value.as_bytes(), Hint::Json),
                    ("args", args.as_bytes(), Hint::Json),
                ],
                &checks,
            )],
        );
        assert_any_order_by(&s, &[(first, &checks), (second, &checks)]);
    }
}

/// The same records scrubbed as a serde Value, as raw JSON bytes and as the
/// fields of a `syslog > cef` chain give the same output and the same counts.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn a_record_scrubs_the_same_from_every_source() {
    use crate::sub::scrub::parse::Hint;

    let mask = CREDENTIAL_MASK;
    assert_every_source(&[
        (
            "chain only: PII in a CEF value",
            &[],
            &[
                (
                    "/cef/msg",
                    "paid with [CREDIT_CARD_REDACTED] from [EMAIL_REDACTED]".into(),
                ),
                ("/cef/suser", "bob".into()),
            ],
        ),
        (
            "credentials",
            &[
                ("db.password", b"hunter2", Hint::Text),
                ("api.key", b"k1", Hint::Text),
                ("note", b"login password=hunter2 ok", Hint::Text),
            ],
            &[
                ("/db/password", mask.into()),
                ("/api/key", mask.into()),
                (
                    "/note",
                    "login password=[CREDENTIAL_FIELD_REDACTED] ok".into(),
                ),
            ],
        ),
        (
            "a number or bool keeps its type unless its name is a credential or anchors a PII check",
            &[
                ("login.pin", b"1234", Hint::Int),
                ("login.enabled", b"true", Hint::Bool),
                ("login.token", b"false", Hint::Bool),
                ("stats.max_tokens", b"4096", Hint::Int),
                ("ts", b"1764116553123", Hint::Int),
                ("card", b"4111111111111111", Hint::Int),
                ("order_id", b"4111111111111111", Hint::Int),
                ("ratio", b"1.5e3", Hint::Float),
            ],
            &[
                ("/login/pin", mask.into()),
                ("/login/enabled", true.into()),
                ("/login/token", mask.into()),
                ("/stats/max_tokens", 4096.into()),
                ("/ts", 1_764_116_553_123_u64.into()),
                ("/card", "[CREDIT_CARD_REDACTED]".into()),
                ("/order_id", 4_111_111_111_111_111_u64.into()),
                ("/ratio", 1500.0.into()),
            ],
        ),
        (
            "a container under a credential name goes whole",
            &[
                ("secrets", br#"["a", {"b": 1}]"#, Hint::Json),
                ("passwords", b"a", Hint::Text),
                ("passwords", b"b", Hint::Text),
                ("api_key.v", b"x", Hint::Text),
                ("api_key.w", b"y", Hint::Text),
                (
                    "doc",
                    br#"{"user": {"password": {"old": "x"}, "n": 5}}"#,
                    Hint::Json,
                ),
            ],
            &[
                ("/secrets", mask.into()),
                ("/passwords", mask.into()),
                ("/api_key", mask.into()),
                ("/doc/user/password", mask.into()),
                ("/doc/user/n", 5.into()),
            ],
        ),
        (
            "pairs",
            &[(
                "fields",
                br#"[["Authorization", "Basic dXNlcjpwYXNz"], ["Accept", "json"], ["password", 7]]"#,
                Hint::Json,
            )],
            &[
                ("/fields/0", serde_json::json!(["Authorization", mask])),
                ("/fields/1", serde_json::json!(["Accept", "json"])),
                ("/fields/2", serde_json::json!(["password", mask])),
            ],
        ),
    ]);
}

/// An object under a credential name hashes the same from a `Value`, raw
/// JSON, parser fields and XML, its members read in key order.
#[cfg(all(
    feature = "scrub-json",
    feature = "parse",
    feature = "xml",
    feature = "format-ndjson"
))]
#[test]
fn a_container_hashes_the_same_from_every_source() {
    use crate::sub::scrub::format::ndjson::Ndjson;
    use crate::sub::scrub::parse::{Fields, Parser};

    let key = HashKey::new(b"container-key-16".to_vec()).unwrap();
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let token = |text: &str| {
        let at = text.find("[CREDENTIAL_FIELD_")?;
        text.get(at..at + "[CREDENTIAL_FIELD_]".len() + 32)
            .map(str::to_owned)
    };
    let json = r#"{"r":{"password":{"b":"y","a":"x"}}}"#;
    let mut tokens = Vec::new();
    let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert!(s.scrub_value_with(&mut value, &mut scratch, &mut report));
    tokens.push(token(&value.to_string()));
    let raw = s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
    tokens.push(token(&String::from_utf8(raw.unwrap()).unwrap()));
    let mut fields = Fields::new();
    assert!(Ndjson::new().parse(json.as_bytes(), &mut fields).is_ok());
    assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let written: Vec<String> = fields
        .iter()
        .map(|(_, v)| String::from_utf8_lossy(&v.bytes).into_owned())
        .collect();
    tokens.push(token(&written.concat()));
    let xml = "<r><password><a>x</a><b>y</b></password></r>";
    let out = s.scrub_xml_with(xml.as_bytes(), &mut scratch, &mut report);
    tokens.push(token(&String::from_utf8(out.unwrap()).unwrap()));
    assert!(tokens[0].is_some(), "{tokens:?}");
    assert!(tokens.iter().all(|t| *t == tokens[0]), "{tokens:?}");
}

/// A string a caller took out of a container and left a null for hashes into
/// the container as the string itself would, and only there.
#[cfg(feature = "scrub-json")]
#[test]
fn a_string_held_out_of_a_container_hashes_into_it() {
    let key = HashKey::new(b"container-key-16".to_vec()).unwrap();
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Hash(key)).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut whole = |record: serde_json::Value,
                     held: &dyn Fn(&serde_json::Value) -> Option<Vec<u8>>| {
        let mut record = record;
        s.scrub_value_held_with(&mut record, held, &mut scratch, &mut report);
        record["r"]["password"].as_str().map(str::to_owned)
    };
    let with = serde_json::json!({"r": {"password": {"b": "y", "a": "x"}}});
    let gap = || serde_json::json!({"r": {"password": {"b": null, "a": "x"}}});
    let want = whole(with, &|_| None);
    assert!(
        want.as_deref()
            .is_some_and(|t| t.starts_with("[CREDENTIAL_FIELD_"))
    );
    let held_y = |slot: &serde_json::Value| slot.is_null().then(|| b"y".to_vec());
    assert_eq!(whole(gap(), &held_y), want);
    let held_z = |slot: &serde_json::Value| slot.is_null().then(|| b"z".to_vec());
    assert_ne!(whole(gap(), &held_z), want);
    assert_ne!(whole(gap(), &|_| None), want);
}

/// An exception names a key holding a dot by its quoted name, as NDJSON
/// writes it.
#[cfg(all(feature = "parse", feature = "format-ndjson"))]
#[test]
fn an_exception_reads_a_dotted_key_apart_from_a_nested_one() {
    use crate::sub::scrub::format::ndjson::Ndjson;
    use crate::sub::scrub::parse::{Fields, Parser};

    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| {
            rules
                .policy()
                .except_fields([r#"labels["app.password"]"#])
                .build()
        })
        .unwrap();
    let record = br#"{"labels":{"app.password":"keep","app":{"password":"drop"}}}"#;
    let mut fields = Fields::new();
    assert!(Ndjson::new().parse(record, &mut fields).is_ok());
    let (mut scratch, mut report) = (s.scratch(), s.report());
    assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let got: Vec<(&str, &[u8])> = field_pairs(&fields);
    assert_eq!(
        got,
        [
            (r#"labels["app.password"]"#, &b"keep"[..]),
            ("labels.app.password", b"[CREDENTIAL_FIELD_REDACTED]"),
        ]
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 1);
}

/// A list or object under a credential name in Fields becomes one text field,
/// and a value inside JSON is replaced in the JSON.
#[cfg(feature = "parse")]
#[test]
fn fields_are_written_back_in_place() {
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint};

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut fields = Fields::new();
    let rows: &[(&str, &[u8], Hint)] = &[
        ("tokens", b"a", Hint::Text),
        ("api_key.v", b"x", Hint::Text),
        ("keep", b"1", Hint::Int),
        ("tokens", b"b", Hint::Text),
        ("api_key.w", b"y", Hint::Text),
        ("j", br#" {"password": "x", "n": 1} "#, Hint::Json),
        ("bad", b"\xffpassword=hunter2", Hint::Text),
    ];
    for (name, bytes, hint) in rows {
        fields.field(name, FieldValue::borrowed(bytes, *hint));
    }
    let changed = s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
    assert!(changed);
    let mask = b"[CREDENTIAL_FIELD_REDACTED]";
    let got: Vec<(&str, &[u8], Hint)> = field_rows(&fields);
    let json = br#" {"password": "[CREDENTIAL_FIELD_REDACTED]", "n": 1} "#;
    let bad = b"\xffpassword=[CREDENTIAL_FIELD_REDACTED]";
    let want: Vec<(&str, &[u8], Hint)> = vec![
        ("tokens", mask, Hint::Text),
        ("api_key", mask, Hint::Text),
        ("keep", b"1", Hint::Int),
        ("j", json, Hint::Json),
        ("bad", bad, Hint::Text),
    ];
    assert_eq!(got, want);

    // Two fields borrowing the same bytes: the JSON one is the one rewritten.
    let shared: &[u8] = br#"{"password":"x"}"#;
    let mut both = Fields::new();
    both.field("body", FieldValue::borrowed(shared, Hint::Text));
    both.field("j", FieldValue::borrowed(shared, Hint::Json));
    let changed = s.scrub_fields_with(&mut both, &mut scratch, &mut report);
    assert!(changed);
    let j = both.get("j").unwrap();
    assert_eq!(
        (&*j.bytes, j.hint),
        (
            &br#"{"password":"[CREDENTIAL_FIELD_REDACTED]"}"#[..],
            Hint::Json
        )
    );
    assert_eq!(both.get("body").unwrap().hint, Hint::Text);

    let mut clean = Fields::new();
    clean.field("n", FieldValue::borrowed(b"1", Hint::Int));
    report.clear();
    let changed = s.scrub_fields_with(&mut clean, &mut scratch, &mut report);
    assert!(!changed);
    assert!(report.is_empty());
}

#[test]
fn a_raw_record_that_is_not_json_fails_closed() {
    use crate::sub::scrub::record::Line;
    const M: &str = "\"[CREDENTIAL_FIELD_REDACTED]\"";

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (bytes, want, masks) in [
        (&br#"{"password": "x",}"#[..], format!("{{{M}:{M}}}"), 2),
        (br#"{"a": "\ud800"}"#, format!("{{{M}: {M}}}"), 2),
        // The byte order mark stays.
        (b"\xef\xbb\xbf{\"a\":", format!("\u{feff}{{{M}:{M}}}"), 2),
    ] {
        report.clear();
        let got = s.scrub_json_with(bytes, &mut scratch, &mut report);
        assert_eq!(s.scrub_json(want.as_bytes()), None, "{bytes:?}");
        assert_eq!(
            got.map(|b| String::from_utf8(b).unwrap()),
            Some(want),
            "{bytes:?}"
        );
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            masks,
            "{bytes:?}"
        );
    }
    let mut masked = Vec::new();
    let line = Line::new(b"password=hunter2");
    let done = s.scrub_record_with(line, &mut scratch, &mut report, |(), out| {
        masked.push(out);
    });
    assert_eq!(done, Ok(()));
    assert_eq!(masked, [b"password=[CREDENTIAL_FIELD_REDACTED]".to_vec()]);
}

/// A scrub that fails adds no count to the caller's report: a record with a
/// value that can't be read once its walk has run, and a record of the
/// caller's own whose scrub errs.
#[cfg(feature = "scrub-json")]
#[test]
fn a_scrub_that_fails_counts_nothing() {
    use std::borrow::Cow;

    use crate::sub::core::Value;

    use crate::sub::scrub::record::{Json, Kind, Miss, Node, Record, Walk};

    /// Raw JSON whose `"unreadable"` value can't be read.
    #[derive(Clone, Copy)]
    struct Unreadable<'a>(Json<'a>);

    impl<'a> Record<'a> for Unreadable<'a> {
        type At = &'a str;

        fn find<K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
            self.0.find(path)
        }

        fn find_below<K: AsRef<str>>(self, at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
            self.0.find_below(at, path)
        }

        fn kind(self, at: &'a str) -> Result<Kind, Miss> {
            self.0.kind(at)
        }

        fn value(self, at: &'a str) -> Result<Value<'a>, Miss> {
            self.0.value(at)
        }

        fn value_exact(self, at: &'a str) -> Result<Value<'a>, Miss> {
            self.0.value_exact(at)
        }

        fn text(self, at: &'a str) -> Result<Cow<'a, str>, Miss> {
            self.0.text(at)
        }
    }

    impl<'a> Walk<'a> for Unreadable<'a> {
        fn walk<F: FnMut(Node<'a, &'a str>)>(self, visit: F) -> Result<(), Miss> {
            self.0.walk(visit)
        }

        fn bytes(self, at: &'a str) -> Result<Cow<'a, [u8]>, Miss> {
            if at == "\"unreadable\"" {
                return Err(Miss::Malformed);
            }
            self.0.bytes(at)
        }
    }

    /// Text of the caller's own whose scrub errs after it has counted.
    #[derive(Debug, Clone)]
    struct Refused(Vec<u8>);

    impl Scrub for Refused {
        type Error = &'static str;

        fn scrub_in_place(
            &mut self,
            scrubber: &Scrubber,
            scratch: &mut ScrubScratch,
            report: &mut Report,
        ) -> Result<bool, &'static str> {
            scrubber.scrub_text_with(&self.0, scratch, report);
            Err("refused")
        }

        fn scrubbed(
            &self,
            scrubber: &Scrubber,
            scratch: &mut ScrubScratch,
            report: &mut Report,
        ) -> Result<Option<Self>, &'static str> {
            scrubber.scrub_text_with(&self.0, scratch, report);
            Err("refused")
        }
    }

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    assert!(
        s.scrub_text_with(b"mail alice@example.com", &mut scratch, &mut report)
            .is_some()
    );
    let before = counts(&report);
    assert_eq!(before.len(), 1);

    let record = Unreadable(Json::new(br#"{"password":"hunter2","note":"unreadable"}"#));
    let mut masked = 0;
    let done = s.scrub_record_with(record, &mut scratch, &mut report, |_, _| masked += 1);
    assert_eq!((done, masked), (Err(Miss::Malformed), 0));
    assert_eq!(counts(&report), before);

    let mut refused = Refused(b"password=hunter2".to_vec());
    let got = s.try_scrub_in_place_with(&mut refused, &mut scratch, &mut report);
    assert_eq!(got, Err("refused"));
    let got = s.try_scrub_with(&refused, &mut scratch, &mut report);
    assert_eq!(got.map(|c| c.0.clone()), Err("refused"));
    assert_eq!(counts(&report), before);
}

#[cfg(feature = "scrub-json")]
mod record_props {
    use proptest::prelude::*;
    use serde_json::Value;

    use super::{HashKey, Redaction, RuleConfig, ScrubRules, scrubbed_three_ways};

    const KEYS: &[&str] = &[
        "password",
        "tokens",
        "max_tokens",
        "user",
        "key",
        "client_auth",
        "headers",
        "msg",
        "a",
        "pin",
        "Authorization",
        "e\"sc",
        "",
        "name",
        "value",
        "type",
        "number",
        "args",
    ];
    const TEXTS: &[&str] = &[
        "hunter2",
        "password",
        "Authorization",
        "alice@example.com",
        "4111 1111 1111 1111",
        "password=hunter2",
        "Bearer abcdefghijklmnop",
        "plain",
        "tab\tand \"quote\"",
        "",
        "pan",
        "card",
        "4111111111111111",
        "--password",
        "-token",
    ];
    /// Text the generator writes only under a credential pair or flag, so
    /// no scrubbed record holds it.
    const SECRET: &str = "s3cretQv7";
    /// A valid card number the generator writes only inside a list or object
    /// a `card` kind names, so no scrubbed record holds it.
    const CARD: &str = "5555555555554444";

    /// A record, root included, that may hold a name and value pair, an
    /// object a kind names and a flag's argument, each a list or object too.
    fn record() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            (-1e21_f64..1e21).prop_map(Value::from),
            prop::sample::select(TEXTS).prop_map(Value::from),
        ];
        leaf.prop_recursive(5, 48, 5, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::vec((prop::sample::select(KEYS), inner.clone()), 0..5)
                    .prop_map(|kv| kv.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()),
                (prop::sample::select(KEYS), inner.clone())
                    .prop_map(|(k, v)| Value::Array(vec![k.into(), v])),
                (prop::sample::select(TEXTS), inner.clone())
                    .prop_map(|(n, v)| serde_json::json!({"name": n, "value": v})),
                (prop::sample::select(TEXTS), inner.clone()).prop_map(
                    |(t, v)| serde_json::json!({"type": t, "number": v, "n": "4111111111111111"})
                ),
                (inner.clone(), 0..3_u8, prop::sample::select(TEXTS)).prop_map(|(v, by, t)| {
                    let held = serde_json::json!({"literal": [SECRET, v]});
                    match by {
                        0 => serde_json::json!(["--password", held]),
                        1 => serde_json::json!({"name": "password", "value": held}),
                        _ => serde_json::json!(
                            {"type": "card", "brand": t, "number": [CARD, {"v": [CARD, v]}]}
                        ),
                    }
                }),
                (prop::sample::select(KEYS), inner, any::<bool>()).prop_map(|(k, v, more)| {
                    let mut args = vec![format!("--{k}").into(), v];
                    if more {
                        args.push(format!("-{k}").into());
                    }
                    Value::Array(args)
                }),
            ]
        })
    }

    proptest! {
        /// Raw bytes scrubbed then parsed equal the same record scrubbed as
        /// a Value, hashed tokens included, and none keeps [`SECRET`] or [`CARD`].
        #[test]
        fn raw_json_scrubs_as_a_value_does(value in record()) {
            let text = serde_json::to_string(&value).unwrap();
            let value: Value = serde_json::from_str(&text).unwrap();
            let key = HashKey::new(*b"proptest-hash-key").unwrap();
            for redaction in [Redaction::Mask, Redaction::Hash(key)] {
                let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
                let s = rules.policy().redaction(redaction).build().unwrap();
                let (got, _) = scrubbed_three_ways(&s, &value);
                let got = got.to_string();
                prop_assert!(!got.contains(SECRET), "{text} -> {got}");
                prop_assert!(!got.contains(&format!("\"{CARD}\"")), "{text} -> {got}");
            }
        }
    }
}

/// What a row of the entry point table holds: no find, a find, or a record
/// its source function can't read and masks.
#[cfg(all(feature = "scrub-json", feature = "xml"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Clean,
    Finds,
    Malformed,
}

/// Runs [`Scrubber::scrub_with`] and [`Scrubber::scrub_in_place_with`] on
/// `target` and holds both to `want`, the source function's answer and
/// counts. `view` reads a record for comparing.
#[cfg(all(feature = "scrub-json", feature = "xml"))]
fn check_pair<T, V>(
    s: &Scrubber,
    name: &str,
    target: &T,
    want: Option<&T>,
    want_counts: &[(String, String)],
    view: impl Fn(&T) -> V,
) where
    T: Scrub<Error = std::convert::Infallible> + std::fmt::Debug,
    V: PartialEq + std::fmt::Debug,
{
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let copy = s.scrub_with(target, &mut scratch, &mut report);
    match (&copy, want) {
        (Cow::Borrowed(got), None) => assert!(std::ptr::eq(*got, target), "{name}"),
        (Cow::Owned(got), Some(w)) => assert_eq!(view(got), view(w), "{name}"),
        (got, w) => panic!("{name}: copy {got:?}, want {w:?}"),
    }
    assert_eq!(counts(&report), want_counts, "{name}: copy counts");
    let mut in_place = target.clone();
    report.clear();
    let changed = s.scrub_in_place_with(&mut in_place, &mut scratch, &mut report);
    let want_view = want.map_or_else(|| view(target), &view);
    assert_eq!(view(&in_place), want_view, "{name}: in place");
    assert_eq!(changed, want.is_some(), "{name}: in place");
    assert_eq!(counts(&report), want_counts, "{name}: in place counts");
}

/// A source function's answer for `input` with its counts, held to `expect`.
#[cfg(all(feature = "scrub-json", feature = "xml"))]
fn answer<T: std::fmt::Debug>(
    s: &Scrubber,
    name: &str,
    expect: Expect,
    run: impl FnOnce(&mut ScrubScratch, &mut Report) -> Option<T>,
) -> (Option<T>, Vec<(String, String)>) {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let got = run(&mut scratch, &mut report);
    let seen = match &got {
        None => Expect::Clean,
        Some(_) if report.count(FIELD_RULE, FindKind::Malformed) > 0 => Expect::Malformed,
        Some(_) => Expect::Finds,
    };
    assert_eq!(seen, expect, "{name}: {got:?}");
    (got, counts(&report))
}

/// The pair over every source agrees with that source's own function: the
/// same bytes and the same counts, a record that doesn't read masked by both.
/// A clean record comes back borrowed, or left in its own buffer.
#[cfg(all(
    feature = "scrub-json",
    feature = "xml",
    feature = "parse",
    feature = "format-syslog",
    feature = "format-cef"
))]
#[test]
fn scrub_in_place_and_scrub_agree_with_each_source_function() {
    use crate::sub::scrub::format;
    use crate::sub::scrub::parse::{Fields, ParsePlan, Parsers};
    use crate::sub::scrub::record::LayerPlan;

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let json_rows: &[(&str, Expect)] = &[
        (
            r#"{"level":"info","msg":"flushed","rows":4096}"#,
            Expect::Clean,
        ),
        (
            r#"{"user":"bob","password":"hunter2","note":"mail alice@example.com","n":1}"#,
            Expect::Finds,
        ),
        (r#"{"user":"bob","password":"hunter2",}"#, Expect::Malformed),
    ];
    for &(text, expect) in json_rows {
        let (want, want_counts) = answer(&s, text, expect, |scratch, report| {
            s.scrub_json_with(text.as_bytes(), scratch, report)
        });
        let want = want.map(JsonBytes);
        let target = JsonBytes(text.as_bytes().to_vec());
        check_pair(&s, text, &target, want.as_ref(), &want_counts, |t| {
            t.0.clone()
        });
        if expect == Expect::Malformed {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        let (want, want_counts) = answer(&s, text, expect, |scratch, report| {
            let mut v = value.clone();
            let changed = s.scrub_value_with(&mut v, scratch, report);
            changed.then_some(v)
        });
        check_pair(&s, text, &value, want.as_ref(), &want_counts, Clone::clone);
    }

    let xml_rows: &[(&str, Expect)] = &[
        ("<r><keep>plain</keep></r>", Expect::Clean),
        (
            "<r><password>hunter2</password><note>alice@example.com</note></r>",
            Expect::Finds,
        ),
        ("<r><a></r>", Expect::Malformed),
    ];
    for &(text, expect) in xml_rows {
        let (want, want_counts) = answer(&s, text, expect, |scratch, report| {
            s.scrub_xml_with(text.as_bytes(), scratch, report)
        });
        let want = want.map(XmlBytes);
        let target = XmlBytes(text.as_bytes().to_vec());
        check_pair(&s, text, &target, want.as_ref(), &want_counts, |t| {
            t.0.clone()
        });
    }

    let text_rows: &[(&str, Expect)] = &[
        ("flushed 4096 rows", Expect::Clean),
        (
            "login password=hunter2 from alice@example.com",
            Expect::Finds,
        ),
    ];
    for &(text, expect) in text_rows {
        let (want, want_counts) = answer(&s, text, expect, |scratch, report| {
            s.scrub_text_with(text.as_bytes(), scratch, report)
        });
        let want = want.map(TextBytes);
        let target = TextBytes(text.as_bytes().to_vec());
        check_pair(&s, text, &target, want.as_ref(), &want_counts, |t| {
            t.0.clone()
        });
    }

    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let chain = "syslog > cef";
    let layers = LayerPlan::from_chain(chain, &registry).unwrap();
    let parse = ParsePlan::from_chain(chain, &registry).unwrap();
    let head = "<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 ";
    let layered_rows: &[(String, Expect)] = &[
        (format!("{head}suser=bob msg=flushed"), Expect::Clean),
        (
            format!("{head}suser=bob msg=paid with 4111 1111 1111 1111 from alice@example.com"),
            Expect::Finds,
        ),
        ("\u{ff}".to_owned(), Expect::Malformed),
    ];
    let field_view = |f: &Fields<'_>| -> Vec<(String, Vec<u8>)> {
        f.iter()
            .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
            .collect()
    };
    for (text, expect) in layered_rows {
        let name = format!("{chain}: {text}");
        let (want, want_counts) = answer(&s, &name, *expect, |scratch, report| {
            s.scrub_layered_with(&layers, text.as_bytes(), scratch, report)
        });
        let want = want.map(|bytes| LayeredBytes {
            plan: &layers,
            bytes,
        });
        let target = LayeredBytes {
            plan: &layers,
            bytes: text.as_bytes().to_vec(),
        };
        check_pair(&s, &name, &target, want.as_ref(), &want_counts, |t| {
            t.bytes.clone()
        });
        if *expect == Expect::Malformed {
            continue;
        }
        let mut fields = Fields::new();
        parse.parse(text.as_bytes(), &mut fields);
        let (want, want_counts) = answer(&s, &name, *expect, |scratch, report| {
            let mut f = fields.clone();
            let changed = s.scrub_fields_with(&mut f, scratch, report);
            changed.then_some(f)
        });
        check_pair(&s, &name, &fields, want.as_ref(), &want_counts, field_view);
    }
}

/// A clean JSON line scrubbed in place keeps its buffer, and the walk's own
/// buffers stay in the scratch from one line to the next, so nothing is
/// allocated or copied.
#[test]
fn a_clean_line_in_place_keeps_every_buffer() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let text =
        br#"{"ts":"2026-12-01T10:00:00Z","level":"info","msg":"flushed","rows":4096,"ok":true}"#;
    let mut line = JsonBytes(Vec::with_capacity(1024));
    line.0.extend_from_slice(text);
    assert!(!s.scrub_in_place_with(&mut line, &mut scratch, &mut report));
    let held = (
        scratch.events.as_ptr(),
        scratch.path.as_ptr(),
        scratch.stack.as_ptr(),
    );
    assert!(scratch.events.capacity() > 0 && scratch.path.capacity() > 0);
    let (ptr, cap) = (line.0.as_ptr(), line.0.capacity());
    for _ in 0..3 {
        report.clear();
        assert!(!s.scrub_in_place_with(&mut line, &mut scratch, &mut report));
        assert_eq!((line.0.as_ptr(), line.0.capacity()), (ptr, cap));
        assert_eq!(line.0, text);
        let now = (
            scratch.events.as_ptr(),
            scratch.path.as_ptr(),
            scratch.stack.as_ptr(),
        );
        assert_eq!(now, held);
        assert!(report.is_empty());
    }
    // A string that opens as JSON and isn't any is read in the scratch too.
    let mut held = JsonBytes(br#"{"message":"[INFO] started"}"#.to_vec());
    for warm in [false, true] {
        let scrub = || s.scrub_in_place_with(&mut held, &mut scratch, &mut report);
        let (changed, asked) = grippo_testkit::alloc::requested_by(scrub);
        assert!(!changed);
        assert!(!warm || asked == 0, "{asked} bytes");
    }
    // A find rewrites the same buffer, which is big enough to hold it.
    line.0.clear();
    line.0
        .extend_from_slice(br#"{"msg":"login","password":"hunter2"}"#);
    assert!(s.scrub_in_place_with(&mut line, &mut scratch, &mut report));
    assert_eq!(
        line.0,
        br#"{"msg":"login","password":"[CREDENTIAL_FIELD_REDACTED]"}"#
    );
    assert_eq!((line.0.as_ptr(), line.0.capacity()), (ptr, cap));
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);
    let mut text = TextBytes(Vec::with_capacity(1024));
    text.0.extend_from_slice(b"password=hunter2");
    let ptr = text.0.as_ptr();
    assert!(s.scrub_in_place_with(&mut text, &mut scratch, &mut report));
    assert_eq!(text.0, b"password=[CREDENTIAL_FIELD_REDACTED]");
    assert_eq!((text.0.as_ptr(), text.0.capacity()), (ptr, 1024));
}

/// A scope of a layer's mount scrubs that layer and below, and leaves every
/// value outside it as it was, uncounted. An exception still beats it.
#[cfg(all(
    feature = "parse",
    feature = "xml",
    feature = "format-syslog",
    feature = "format-cef",
    feature = "format-kv"
))]
#[test]
fn a_scope_scrubs_one_layer() {
    use crate::sub::scrub::format;
    use crate::sub::scrub::parse::Parsers;
    use crate::sub::scrub::record::LayerPlan;

    /// Chain, record, scope, exceptions, what comes back, and the credential
    /// and email redactions counted.
    type Case<'c> = (
        &'c str,
        &'c str,
        &'c [&'c str],
        &'c [&'c str],
        &'c str,
        u32,
        u32,
    );

    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let xml = r#"ndjson > field("doc"):xml"#;
    let doc = r#"{"password":"hunter2","doc":"<e><password>hunter2</password><n>alice@example.com</n></e>"}"#;
    let kv = r#"syslog > cef > field("msg"):kv"#;
    let cef = r"CEF:0|Acme|Gate|1.0|100|login|5|suser=alice@example.com msg=password\=hunter2";
    let plain = format!("<134>Oct 30 16:05:55 fw01 app: {cef}");
    // An email in the syslog header, which the scope keeps out of reach.
    let host = format!("<134>Oct 30 16:05:55 bob@example.com app: {cef}");
    let masked = r"CEF:0|Acme|Gate|1.0|100|login|5|suser=[EMAIL_REDACTED] msg=password\=[CREDENTIAL_FIELD_REDACTED]";
    let msg_only = r"CEF:0|Acme|Gate|1.0|100|login|5|suser=alice@example.com msg=password\=[CREDENTIAL_FIELD_REDACTED]";
    let cases: &[Case<'_>] = &[
        (
            xml,
            doc,
            &[],
            &[],
            r#"{"password":"[CREDENTIAL_FIELD_REDACTED]","doc":"<e><password>[CREDENTIAL_FIELD_REDACTED]</password><n>[EMAIL_REDACTED]</n></e>"}"#,
            2,
            1,
        ),
        (
            xml,
            doc,
            &["doc"],
            &[],
            r#"{"password":"hunter2","doc":"<e><password>[CREDENTIAL_FIELD_REDACTED]</password><n>[EMAIL_REDACTED]</n></e>"}"#,
            1,
            1,
        ),
        (
            xml,
            doc,
            &["doc.e.n"],
            &[],
            r#"{"password":"hunter2","doc":"<e><password>hunter2</password><n>[EMAIL_REDACTED]</n></e>"}"#,
            0,
            1,
        ),
        (
            xml,
            doc,
            &["doc"],
            &["doc.e.n"],
            r#"{"password":"hunter2","doc":"<e><password>[CREDENTIAL_FIELD_REDACTED]</password><n>alice@example.com</n></e>"}"#,
            1,
            0,
        ),
        (xml, doc, &["nope"], &[], doc, 0, 0),
        // An element named with PII outside the scope is no name to read.
        (
            xml,
            r#"{"doc":"<e><GB82WEST12345698765432>1</GB82WEST12345698765432><n>alice@example.com</n></e>"}"#,
            &["doc.e.n"],
            &[],
            r#"{"doc":"<e><GB82WEST12345698765432>1</GB82WEST12345698765432><n>[EMAIL_REDACTED]</n></e>"}"#,
            0,
            1,
        ),
        (
            kv,
            &plain,
            &[],
            &[],
            &format!("<134>Oct 30 16:05:55 fw01 app: {masked}"),
            1,
            1,
        ),
        (
            kv,
            &host,
            &["cef"],
            &[],
            &format!("<134>Oct 30 16:05:55 bob@example.com app: {masked}"),
            1,
            1,
        ),
        (
            kv,
            &host,
            &["cef.msg"],
            &[],
            &format!("<134>Oct 30 16:05:55 bob@example.com app: {msg_only}"),
            1,
            0,
        ),
        (
            kv,
            &host,
            &["cef"],
            &["cef.suser"],
            &format!("<134>Oct 30 16:05:55 bob@example.com app: {msg_only}"),
            1,
            0,
        ),
    ];
    for &(chain, record, only, except, want, fields, emails) in cases {
        let name = format!("{chain} only {only:?} except {except:?}");
        let s = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| {
                rules
                    .policy()
                    .only_fields(only)
                    .except_fields(except)
                    .build()
            })
            .unwrap();
        let layers = LayerPlan::from_chain(chain, &registry).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let target = LayeredBytes {
            plan: &layers,
            bytes: record.as_bytes().to_vec(),
        };
        let got = s.scrub_with(&target, &mut scratch, &mut report);
        assert_eq!(String::from_utf8_lossy(&got.bytes), want, "{name}");
        assert_eq!(matches!(got, Cow::Owned(_)), want != record, "{name}");
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Redacted),
            fields,
            "{name}"
        );
        assert_eq!(report.count("email", FindKind::Redacted), emails, "{name}");
        let excepted = report.count("email", FindKind::ExceptedField);
        assert_eq!(excepted, u32::from(!except.is_empty()), "{name}");
        if only == ["nope"] {
            assert!(report.is_empty(), "{name}");
        }
    }
}

/// A malformed scope path is skipped, or fails a strict build, as a
/// malformed exception is.
#[test]
fn a_malformed_scope_is_refused() {
    let lenient = lenient(&RuleConfig::default())
        .policy()
        .only_fields(["a..b", "ok"])
        .build()
        .unwrap();
    let bad: Vec<&SkipTarget> = lenient.skipped().iter().map(|s| &s.target).collect();
    assert_eq!(bad, [&SkipTarget::FieldPath("a..b".into())]);
    // A path the strict path reader refuses, an unclosed `["` among them,
    // never scopes a strict build to a field no record has.
    for bad in ["*", "a[\"b", "a[\"b\"]c", "a[x]"] {
        let strict = ScrubRules::builder()
            .strictness(Strictness::Strict)
            .build(&RuleConfig::default())
            .and_then(|rules| rules.policy().only_fields([bad]).build());
        assert!(
            matches!(
                strict,
                Err(ScrubError::Skipped {
                    reason: SkipReason::BadFieldPath,
                    ..
                })
            ),
            "{bad}"
        );
    }
    // scrub_field_with honours the scope: a path outside it is left alone, uncounted.
    let (mut scratch, mut report) = (lenient.scratch(), lenient.report());
    let out = lenient.scrub_field_with(&["password"], b"hunter2", &mut scratch, &mut report);
    assert_eq!((out, report.is_empty()), (None, true));
    let out = lenient.scrub_field_with(&["ok", "password"], b"hunter2", &mut scratch, &mut report);
    assert_eq!(out.as_deref(), Some(&b"[CREDENTIAL_FIELD_REDACTED]"[..]));
}

/// `a.*` as a scope holds the fields below `a`, not `a` itself, as it does as
/// an exception.
#[test]
fn a_star_scope_leaves_its_own_field_alone() {
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().only_fields(["user.*"]).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let own = s.scrub_field_with(&["user"], b"bob@example.com", &mut scratch, &mut report);
    assert_eq!((own, report.is_empty()), (None, true));
    let below = s.scrub_field_with(
        &["user", "mail"],
        b"bob@example.com",
        &mut scratch,
        &mut report,
    );
    assert!(below.is_some());
    assert_eq!(report.count("email", FindKind::Redacted), 1);
}

/// A document that breaks after a find comes back masked, in place and as a
/// copy, and counts its masks as `malformed` beside what earlier records
/// counted.
#[cfg(feature = "xml")]
#[test]
fn a_document_that_breaks_after_a_find_comes_back_masked() {
    use crate::sub::scrub::scrub::XmlBytes;
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut good = XmlBytes(b"<r><password>hunter2</password></r>".to_vec());
    assert!(s.scrub_in_place_with(&mut good, &mut scratch, &mut report));
    let broken = XmlBytes(b"<r><password>hunter2</password><a></r>".to_vec());
    let m = "[CREDENTIAL_FIELD_REDACTED]";
    let want = format!("<redacted>{m}</redacted>").into_bytes();
    let mut line = broken.clone();
    assert!(s.scrub_in_place_with(&mut line, &mut scratch, &mut report));
    assert_eq!(line.0, want);
    let copy = s.scrub_with(&broken, &mut scratch, &mut report);
    assert_eq!(copy.0, want);
    assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 2);
}

/// A JSON record that doesn't parse, with a lone surrogate escape, a byte
/// that isn't UTF-8 or secrets placed where a colon makes a
/// token look like a key. Every token is masked, keys included, and what
/// comes back is JSON of the same kind that scrubs to itself. `~` in an
/// expected output is one mask, and `#` a numbered key.
#[test]
fn a_json_record_that_does_not_parse_fails_closed_and_masks_every_token() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let secret = "hunter2secret";
    let masked_as = |t: &str| {
        let mut n = 1;
        let parts = t.chars().map(|c| match c {
            '~' => format!("\"{M}\""),
            '#' => {
                n += 1;
                format!("\"{M}_{n}\"")
            }
            c => c.to_string(),
        });
        parts.collect::<String>().into_bytes()
    };
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        (
            "lone high surrogate escape",
            br#"{"msg":"\ud83d","password":"hunter2secret"}"#.to_vec(),
            masked_as("{~:~,#:~}"),
        ),
        (
            "lone low surrogate escape",
            br#"{"msg":"\udc80","password":"hunter2secret"}"#.to_vec(),
            masked_as("{~:~,#:~}"),
        ),
        (
            "invalid UTF-8 byte",
            b"{\"msg\":\"caf\xE9\",\"password\":\"hunter2secret\"}".to_vec(),
            masked_as("{~:~,#:~}"),
        ),
        (
            "truncated UTF-8 at the end of a value",
            b"{\"msg\":\"caf\xC3\",\"password\":\"hunter2secret\"}".to_vec(),
            masked_as("{~:~,#:~}"),
        ),
        (
            "a number, a bare key and bare words",
            br#"{pin: 123456, "n": -1.5e3, "ok": true, "x": null, "w": hunter2secret, "m": "\ud800"}"#.to_vec(),
            masked_as("{~: ~, #: ~, #: ~, #: ~, #: ~, #: ~}"),
        ),
        (
            "nested and in a list",
            br#"{"a":{"b":["hunter2secret",{"password":"x"}],"c":"\udc00"}}"#.to_vec(),
            masked_as("{~:{#:[~,{#:~}],#:~}}"),
        ),
        (
            "a secret in the key position",
            br#"{"hunter2secret": "v", "m": "\ud800"}"#.to_vec(),
            masked_as("{~: ~, #: ~}"),
        ),
        (
            "a bare secret in the key position",
            br#"{hunter2secret: 1, "m": "\ud800"}"#.to_vec(),
            masked_as("{~: ~, #: ~}"),
        ),
        (
            "a colon in a list",
            br#"["hunter2secret":1, "\ud800"]"#.to_vec(),
            masked_as("[~]"),
        ),
        (
            "a colon after a token that follows another with no colon",
            br#"{"a" "hunter2secret": 1}"#.to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "an object truncated below the root",
            br#"{"a":{"hunter2secret":"x""#.to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "a list truncated after a colon",
            br#"{"a":["hunter2secret":"#.to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "a string that never closes",
            br#"{"password":"hunter2secret"#.to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "an escape that ends the record",
            br#"{"password":"hunter2secret\"#.to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "no token at all",
            b"{".to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "delimiters alone",
            b"{,}".to_vec(),
            masked_as("{~:~}"),
        ),
        (
            "a colon alone",
            b":".to_vec(),
            masked_as("~"),
        ),
        (
            "a closing bracket alone",
            b" ]\n".to_vec(),
            masked_as("~"),
        ),
    ];
    for (name, input, want) in cases {
        report.clear();
        let got = s
            .scrub_json_with(&input, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{name}: the original bytes came back"));
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&want),
            "{name}"
        );
        assert!(
            !got.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "{name}"
        );
        assert!(report.changed(), "{name}");
        assert_eq!(s.scrub_json(&got), None, "{name}: scrubs again");
        let masks = String::from_utf8_lossy(&want).matches(M).count();
        assert_eq!(
            usize::try_from(report.count(FIELD_RULE, FindKind::Malformed)).unwrap(),
            masks,
            "{name}"
        );
        // In place gives the same bytes and the same count.
        let mut line = JsonBytes(input.clone());
        report.clear();
        assert!(
            s.scrub_in_place_with(&mut line, &mut scratch, &mut report),
            "{name}"
        );
        assert_eq!(line.0, want, "{name}");
        assert_eq!(
            usize::try_from(report.count(FIELD_RULE, FindKind::Malformed)).unwrap(),
            masks,
            "{name}"
        );
        assert_eq!(
            s.scrub_with(&JsonBytes(input), &mut scratch, &mut report).0,
            want,
            "{name}"
        );
    }
}

/// A record that parses is scrubbed in place, with no `Malformed` count.
#[test]
fn a_json_record_that_parses_is_scrubbed_with_no_malformed_count() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let ok = s
        .scrub_json_with(
            br#"{"msg":"\ud83d\ude00","password":"hunter2secret"}"#,
            &mut scratch,
            &mut report,
        )
        .unwrap();
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
    assert_eq!(
        String::from_utf8(ok).unwrap(),
        r#"{"msg":"\ud83d\ude00","password":"[CREDENTIAL_FIELD_REDACTED]"}"#
    );
}

/// Under observe a record that doesn't parse is counted and left alone,
/// one with no token in it included.
#[test]
fn an_observing_scrub_counts_a_record_that_does_not_parse_and_leaves_it() {
    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (input, masks) in [
        (&br#"{"msg":"\ud83d","password":"hunter2secret"}"#[..], 4),
        (br#"{"password":"hunter2secret"#, 2),
        (b"{,}", 2),
    ] {
        report.clear();
        assert_eq!(
            s.scrub_json_with(input, &mut scratch, &mut report),
            None,
            "{input:?}"
        );
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            masks,
            "{input:?}"
        );
        assert!(!report.changed(), "{input:?}");
        let mut line = JsonBytes(input.to_vec());
        report.clear();
        assert!(
            !s.scrub_in_place_with(&mut line, &mut scratch, &mut report),
            "{input:?}"
        );
        assert_eq!(line.0, input, "{input:?}");
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            masks,
            "{input:?}"
        );
    }
}

/// Every record the corpus holds that isn't JSON comes back as JSON of its
/// kind with no token kept: the `JSONTestSuite` files that must be rejected,
/// and each naughty string put in a bare value, a key and a truncated list
/// beside a secret.
#[test]
fn corpus_records_that_do_not_parse_come_back_with_every_token_masked() {
    use crate::sub::scrub::shared_tests::corpus;
    const SECRET: &str = "hunter2secret";

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut rejected = 0_usize;
    let mut check = |name: &str, input: &[u8]| {
        report.clear();
        let got = s.scrub_json_with(input, &mut scratch, &mut report);
        if report.count(FIELD_RULE, FindKind::Malformed) == 0 {
            return;
        }
        rejected += 1;
        let got = got.unwrap_or_else(|| panic!("{name}: the original bytes came back"));
        assert!(report.changed(), "{name}");
        let text = String::from_utf8_lossy(&got);
        assert!(only_json_masks(input, &got), "{name}: {text:?}");
    };

    for (_, file, bytes) in corpus::files("json-suite") {
        if file.path.contains("/n_") {
            check(&file.path, &bytes);
        }
    }
    let list = corpus::file_bytes("naughty-strings", "blns.txt");
    for (n, line) in corpus::lines(&list) {
        let line = String::from_utf8_lossy(line);
        for (what, record) in [
            (
                "value",
                format!("{{\"password\":\"{SECRET}\",\"n\":{line}}}"),
            ),
            ("key", format!("{{{line}:\"{SECRET}\"}}")),
            ("list", format!("[{line}:\"{SECRET}\"")),
        ] {
            check(&format!("blns:{n} as a {what}"), record.as_bytes());
        }
    }
    assert!(rejected > 200, "only {rejected} records were rejected");
}

/// An XML document a walk doesn't read comes back as one masked element,
/// which scrubs to itself.
#[cfg(feature = "xml")]
#[test]
fn an_xml_document_that_does_not_read_fails_closed_as_one_element() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (name, input) in [
        (
            "a close tag that doesn't match",
            &b"<r><password>hunter2secret</password><a></r>"[..],
        ),
        (
            "an element that never closes",
            br#"<r a="hunter2secret x" b = 'y'><c/>"#,
        ),
        ("a close tag cut short", b"<r><!-- don't --></r"),
        (
            "a document in an encoding the walk doesn't read",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>caf\xe9 hunter2secret</r>",
        ),
        ("UTF-16", b"\xff\xfe<\x00r\x00>\x00h\x00"),
        ("a value that never closes", br#"<r a="hunter2secret"#),
        ("an empty document", b""),
    ] {
        report.clear();
        let got = s
            .scrub_xml_with(input, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{name}: the original bytes came back"));
        assert_eq!(got, ONE_ELEMENT, "{name}");
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 1, "{name}");
        let mut doc = XmlBytes(input.to_vec());
        assert!(
            s.scrub_in_place_with(&mut doc, &mut scratch, &mut report),
            "{name}"
        );
        assert_eq!(doc.0, got, "{name}");
        let again = s.scrub_in_place_with(&mut doc, &mut scratch, &mut report);
        assert!(!again, "{name}: scrubs again");
    }
}

/// What an XML document that fails closed becomes.
#[cfg(feature = "xml")]
const ONE_ELEMENT: &[u8] = b"<redacted>[CREDENTIAL_FIELD_REDACTED]</redacted>";

/// `got` less the byte order mark it has where `input` has one.
fn unmarked<'a>(input: &[u8], got: &'a [u8]) -> &'a [u8] {
    let bom = crate::sub::core::UTF8_BOM;
    let bare = got.strip_prefix(bom).filter(|_| input.starts_with(bom));
    bare.unwrap_or(got)
}

/// Whether `got` is JSON of the kind `input` starts as, every name and value
/// in it a mask and no two names of an object alike.
fn only_json_masks(input: &[u8], got: &[u8]) -> bool {
    use serde_json::Value;
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let got = unmarked(input, got);
    let input = unmarked(input, input);
    let Ok(value) = serde_json::from_slice::<Value>(got) else {
        return false;
    };
    let mut only = match input.trim_ascii_start().first() {
        Some(b'{') => value.is_object(),
        Some(b'[') => value.is_array(),
        _ => true,
    };
    let (mut todo, mut names) = (vec![&value], 0);
    while let Some(value) = todo.pop() {
        match value {
            Value::Array(items) => todo.extend(items),
            Value::Object(map) => {
                names += map.len();
                let number = |n: &str| n.bytes().all(|b| b == b'_' || b.is_ascii_digit());
                only &= map.keys().all(|k| k.strip_prefix(M).is_some_and(number));
                todo.extend(map.values());
            }
            value => only &= value == M,
        }
    }
    // A mask holds no `:`, so each is a name's, and a name read twice is short of one.
    only && names == String::from_utf8_lossy(got).matches(':').count()
}

/// Every whole-record entry point fails closed on real records it can't
/// read: the `JSONTestSuite` files that must be rejected and the XML corpus,
/// local files included where they are cached, each also with a byte that
/// isn't UTF-8 put in its middle and cut short there. Each goes to raw JSON
/// and XML, through layers that read it as JSON or XML, set inside a JSON
/// record's field read as JSON or XML beside a password, and as parser
/// fields too deep to walk. None comes back as it was, or with any byte of
/// its tokens, and in place and as a copy agree.
#[cfg(all(feature = "xml", feature = "parse"))]
#[test]
fn every_entry_point_fails_closed_on_corpus_records_that_do_not_read() {
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint, Parsers};
    use crate::sub::scrub::record::LayerPlan;
    use crate::sub::scrub::shared_tests::corpus;

    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    /// The lines taken from each file of XML lines, which bounds the run.
    const LINES_PER_FILE: usize = 100;

    /// Holds one entry point's answer `got` for `input`, `place` what it left
    /// in place, counting it under `entry` when it failed closed.
    fn held(
        rejected: &mut BTreeMap<String, usize>,
        entry: &str,
        input: &[u8],
        got: Option<Vec<u8>>,
        place: &[u8],
        report: &Report,
    ) {
        if report.count(FIELD_RULE, FindKind::Malformed) == 0 {
            return;
        }
        *rejected.entry(entry.to_owned()).or_default() += 1;
        let at = String::from_utf8_lossy(&input[..input.len().min(80)]);
        let got = got.unwrap_or_else(|| panic!("{entry} {at:?}: the original bytes came back"));
        let xml = [ONE_ELEMENT, M.as_bytes()].contains(&unmarked(input, &got));
        assert!(
            xml || only_json_masks(input, &got),
            "{entry} {at:?}: {:?}",
            String::from_utf8_lossy(&got)
        );
        assert!(!got.windows(7).any(|w| w == b"hunter2"), "{entry} {at:?}");
        assert_eq!(place, got, "{entry} {at:?}: in place");
    }

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let registry = Parsers::new();
    let plan = |chain: &str| LayerPlan::from_chain(chain, &registry).unwrap();
    let plans = [
        ("layers ndjson", plan("ndjson"), false),
        ("layers xml", plan("xml"), false),
        (
            "layers ndjson > xml",
            plan(r#"ndjson > field("doc"):xml"#),
            true,
        ),
        (
            "layers ndjson > ndjson",
            plan(r#"ndjson > field("doc"):ndjson"#),
            true,
        ),
    ];
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for (_, file, bytes) in corpus::files("json-suite") {
        if file.path.contains("/n_") {
            inputs.push((file.path.clone(), bytes));
        }
    }
    for (_, file, bytes) in corpus::files("xml").chain(corpus::files("xml-lines")) {
        match file.unit {
            corpus::Unit::File => inputs.push((file.path.clone(), bytes)),
            corpus::Unit::Line => {
                for (n, line) in corpus::lines(&bytes).take(LINES_PER_FILE) {
                    inputs.push((format!("{}:{n}", file.path), line.to_vec()));
                }
            }
        }
    }
    for i in 0..inputs.len() {
        let (name, bytes) = inputs[i].clone();
        let mid = bytes.len() / 2;
        let mut bad = bytes.clone();
        bad.insert(mid, 0xff);
        inputs.push((format!("{name} with 0xff"), bad));
        inputs.push((format!("{name} cut"), bytes[..mid].to_vec()));
    }

    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut ignored = s.report();
    let mut rejected: BTreeMap<String, usize> = BTreeMap::new();
    let deep = vec!["k"; 66].join(".");
    for (name, input) in &inputs {
        report.clear();
        let got = s.scrub_json_with(input, &mut scratch, &mut report);
        let mut line = JsonBytes(input.clone());
        s.scrub_in_place_with(&mut line, &mut scratch, &mut ignored);
        held(&mut rejected, "json", input, got, &line.0, &report);

        report.clear();
        let got = s.scrub_xml_with(input, &mut scratch, &mut report);
        let mut doc = XmlBytes(input.clone());
        s.scrub_in_place_with(&mut doc, &mut scratch, &mut ignored);
        held(&mut rejected, "xml", input, got, &doc.0, &report);

        let doc = serde_json::to_string(&String::from_utf8_lossy(input)).unwrap();
        let wrapped = format!(r#"{{"password":"hunter2","doc":{doc}}}"#).into_bytes();
        for (chain, layers, inside) in &plans {
            let record = if *inside { &wrapped } else { input };
            report.clear();
            let got = s.scrub_layered_with(layers, record, &mut scratch, &mut report);
            let mut target = LayeredBytes {
                plan: layers,
                bytes: record.clone(),
            };
            s.scrub_in_place_with(&mut target, &mut scratch, &mut ignored);
            held(&mut rejected, chain, record, got, &target.bytes, &report);
        }

        let mut fields = Fields::new();
        fields.field(deep.as_str(), FieldValue::borrowed(input, Hint::Text));
        fields.field("password", FieldValue::borrowed(b"hunter2", Hint::Text));
        fields.field("msg", FieldValue::borrowed(input, Hint::Json));
        report.clear();
        let copy = s
            .scrub_with(&fields, &mut scratch, &mut report)
            .into_owned();
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            3,
            "fields {name}"
        );
        s.scrub_fields_with(&mut fields, &mut scratch, &mut ignored);
        let want = [deep.as_str(), "password", "msg"].map(|n| (n, M.as_bytes(), Hint::Text));
        for f in [&copy, &fields] {
            let values: Vec<(&str, &[u8], Hint)> = field_rows(f);
            assert_eq!(values, want, "fields {name}");
        }
        *rejected.entry("fields".to_owned()).or_default() += 1;
    }
    println!("records each entry point failed closed on: {rejected:?}");
    for (entry, floor) in [
        ("json", 2_500),
        ("xml", 2_100),
        ("layers ndjson", 2_500),
        ("layers xml", 2_100),
        ("layers ndjson > xml", 900),
        ("layers ndjson > ndjson", 110),
        ("fields", inputs.len()),
    ] {
        let n = rejected.get(entry).copied().unwrap_or(0);
        assert!(n >= floor, "{entry}: only {n} records failed closed");
    }
}

/// Under observe, a document, a layered record and fields that don't read are
/// counted and left as they were.
#[cfg(all(feature = "xml", feature = "parse"))]
#[test]
fn an_observing_scrub_counts_every_record_that_does_not_read_and_leaves_it() {
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint, Parsers};
    use crate::sub::scrub::record::LayerPlan;

    let s = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let broken = b"<r><password>hunter2secret</password><a></r>";
    assert_eq!(s.scrub_xml_with(broken, &mut scratch, &mut report), None);
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 1);
    let mut doc = XmlBytes(broken.to_vec());
    assert!(!s.scrub_in_place_with(&mut doc, &mut scratch, &mut report));
    assert_eq!(doc.0, broken);

    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &Parsers::new()).unwrap();
    let record = br#"{"doc":"<r><password>hunter2secret</password><a></r>"}"#;
    report.clear();
    assert_eq!(
        s.scrub_layered_with(&layers, record, &mut scratch, &mut report),
        None
    );
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 2);
    assert!(!report.changed());

    let deep = vec!["k"; 66].join(".");
    let mut fields = Fields::new();
    fields.field(&deep, FieldValue::borrowed(b"hunter2secret", Hint::Text));
    let before = fields.clone();
    report.clear();
    assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 1);
    assert_eq!(fields, before);
}

/// Fields holding a `Hint::Json` value that doesn't parse fail closed: every
/// `JSONTestSuite` file with a byte that isn't UTF-8 put in its middle, beside
/// a password and a plain field, comes back with every value the mask and one
/// `malformed` count a field, in place and as a copy.
#[cfg(feature = "parse")]
#[test]
fn fields_with_a_json_field_that_does_not_parse_fail_closed() {
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint};
    use crate::sub::scrub::shared_tests::corpus;

    const M: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut ran = 0;
    for (_, file, bytes) in corpus::files("json-suite") {
        let mut bad = bytes.clone();
        bad.insert(bytes.len() / 2, 0xff);
        let mut fields = Fields::new();
        fields.field("doc", FieldValue::borrowed(&bad, Hint::Json));
        fields.field("password", FieldValue::borrowed(b"hunter2", Hint::Text));
        fields.field("note", FieldValue::borrowed(b"flushed", Hint::Text));
        report.clear();
        let copy = s
            .scrub_with(&fields, &mut scratch, &mut report)
            .into_owned();
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            3,
            "{}",
            file.path
        );
        assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        for f in [&copy, &fields] {
            let values: Vec<(&[u8], Hint)> =
                field_rows(f).into_iter().map(|(_, b, h)| (b, h)).collect();
            assert_eq!(values, [(M, Hint::Text); 3], "{}", file.path);
        }
        ran += 1;
    }
    assert!(ran > 300, "only {ran} files");
}

/// `scrub_record_with` over a layered record whose inner layer opens and doesn't
/// walk is an error before it reports a replacement: each XML corpus document
/// that opens with `<`, a `<` added after its end so it can't read, set in a
/// JSON field beside a password.
#[cfg(all(feature = "xml", feature = "parse"))]
#[test]
fn scrub_record_refuses_a_layered_record_whose_layer_does_not_walk() {
    use crate::sub::scrub::parse::Parsers;
    use crate::sub::scrub::record::{LayerCache, LayerPlan, Miss};
    use crate::sub::scrub::shared_tests::corpus;

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &Parsers::new()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut ran = 0;
    for (_, file, bytes) in corpus::files("xml") {
        let text = String::from_utf8_lossy(&bytes);
        if !text
            .trim_start_matches(|c: char| c.is_ascii_whitespace())
            .starts_with('<')
        {
            continue;
        }
        let doc = serde_json::to_string(&format!("{text}<")).unwrap();
        let record = format!(r#"{{"password":"hunter2","doc":{doc}}}"#).into_bytes();
        let cache = LayerCache::new();
        let layered = layers.open(&record, &cache).unwrap();
        let mut replaced = 0;
        let done = s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| replaced += 1);
        assert_eq!((done, replaced), (Err(Miss::Malformed), 0), "{}", file.path);
        report.clear();
        let got = s
            .scrub_layered_with(&layers, &record, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{}: the original bytes came back", file.path));
        assert!(only_json_masks(&record, &got), "{}", file.path);
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            4,
            "{}",
            file.path
        );
        ran += 1;
    }
    assert!(ran > 50, "only {ran} documents");
}

/// A body or field whose formats all refuse it reads as the plain value it
/// is, as a hop's `raw` fallback says, unless something named it as one of
/// those formats. Every real syslog line goes through `syslog > cef` twice:
///
/// - As it is, with a password pair added to its body. A body that doesn't
///   start `CEF:` is named by nothing, so the text layer masks the pair and
///   nothing counts as malformed. Failing closed there would mask most lines.
/// - With `CEF:0|` put before its body, which leaves the CEF header short.
///   syslog's hint and CEF's own marker name the body, so the record is
///   masked whole, for a scrubber scoped to `cef` too, and
///   `scrub_record_with` refuses it before any replacement.
///
/// Each body goes into a JSON field read as CEF the same way, where CEF's
/// marker alone names the broken one.
#[cfg(all(feature = "parse", feature = "format-syslog", feature = "format-cef"))]
#[test]
fn a_refused_body_is_plain_unless_its_format_named_it() {
    use crate::sub::scrub::format;
    use crate::sub::scrub::format::cef::Cef;
    use crate::sub::scrub::format::syslog::Syslog;
    use crate::sub::scrub::parse::{Fields, Parsed, Parser, Parsers};
    use crate::sub::scrub::record::{LayerCache, LayerPlan, Miss, Record};
    use crate::sub::scrub::shared_tests::corpus;

    const M: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let layers = LayerPlan::from_chain("syslog > cef", &registry).unwrap();
    let in_json = LayerPlan::from_chain(r#"ndjson > field("msg"):cef"#, &registry).unwrap();
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let scoped = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().only_fields(["cef"]).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let (mut plain, mut broken, mut opened) = (0_usize, 0_usize, 0_usize);
    corpus::for_each_record_of(&["syslog", "cef"], |r| {
        let mut fields = Fields::new();
        let Ok(Parsed::Body { span, .. }) = Syslog::new().parse(r.bytes, &mut fields) else {
            return;
        };
        let body = &r.bytes[span.clone()];
        let with_body = |body: &[u8]| [&r.bytes[..span.start], body, &r.bytes[span.end..]].concat();
        let as_json = |body: &[u8]| {
            let msg = serde_json::to_string(&String::from_utf8_lossy(body)).unwrap();
            format!(r#"{{"password":"hunter2","msg":{msg}}}"#).into_bytes()
        };

        let line = with_body(&[body, b" password=hunter2"].concat());
        let cache = LayerCache::new();
        let Ok(layered) = layers.open(&line, &cache) else {
            return;
        };
        if layered.find(&["cef"]).is_ok() {
            opened += 1;
        } else if !body.starts_with(b"CEF:") {
            plain += 1;
            report.clear();
            let got = s
                .scrub_layered_with(&layers, &line, &mut scratch, &mut report)
                .unwrap_or_else(|| panic!("{}: the password came back", r.at()));
            assert_eq!(
                report.count(FIELD_RULE, FindKind::Malformed),
                0,
                "{}",
                r.at()
            );
            assert!(
                got.ends_with(b"password=[CREDENTIAL_FIELD_REDACTED]"),
                "{}",
                r.at()
            );
            report.clear();
            let got = s.scrub_layered_with(&in_json, &as_json(body), &mut scratch, &mut report);
            assert_eq!(
                report.count(FIELD_RULE, FindKind::Malformed),
                0,
                "{}",
                r.at()
            );
            assert!(got.is_some(), "{}: the password came back", r.at());
        }

        let short = [&b"CEF:0|"[..], body, b" password=hunter2"].concat();
        if Cef::new()
            .parse(&short, &mut Fields::new())
            .is_ok_and(|p| p != Parsed::NoMatch)
        {
            return;
        }
        broken += 1;
        let line = with_body(&short);
        for (who, scrubber) in [("all", &s), ("scoped to cef", &scoped)] {
            report.clear();
            let got = scrubber.scrub_layered_with(&layers, &line, &mut scratch, &mut report);
            assert_eq!(got.as_deref(), Some(M), "{} {who}", r.at());
            assert_eq!(
                report.count(FIELD_RULE, FindKind::Malformed),
                1,
                "{} {who}",
                r.at()
            );
        }
        let cache = LayerCache::new();
        let layered = layers.open(&line, &cache).unwrap();
        let mut replaced = 0;
        let done = s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| replaced += 1);
        assert_eq!((done, replaced), (Err(Miss::Malformed), 0), "{}", r.at());
        report.clear();
        let got = s
            .scrub_layered_with(&in_json, &as_json(&short), &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{}: the original bytes came back", r.at()));
        assert!(only_json_masks(b"{", &got), "{}", r.at());
        assert_eq!(
            report.count(FIELD_RULE, FindKind::Malformed),
            4,
            "{}",
            r.at()
        );
    });
    println!("syslog lines: CEF opened {opened}, plain {plain}, broken {broken}");
    assert!(
        plain > 1_000 && broken > 1_000 && opened > 0,
        "{plain} plain, {broken} broken, {opened} opened"
    );
}

/// A field mounted as a layer is read as bytes, so its format's marker is
/// seen whether it's UTF-8 or not. Every real syslog line, its message made
/// `CEF:0|` with a short header, a byte that isn't UTF-8 and a password,
/// goes through `syslog > field("message"):cef`. The record is masked whole,
/// for a scrubber scoped below the CEF layer too, and observe counts it.
#[cfg(all(feature = "parse", feature = "format-syslog", feature = "format-cef"))]
#[test]
fn a_mounted_field_named_by_its_marker_fails_closed_utf8_or_not() {
    use crate::sub::scrub::format;
    use crate::sub::scrub::format::cef::Cef;
    use crate::sub::scrub::format::syslog::Syslog;
    use crate::sub::scrub::parse::{Fields, Parsed, Parser, Parsers};
    use crate::sub::scrub::record::{LayerCache, LayerPlan};
    use crate::sub::scrub::shared_tests::corpus;

    const M: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let layers = LayerPlan::from_chain(r#"syslog > field("message"):cef"#, &registry).unwrap();
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let below = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().only_fields(["message.*"]).build())
        .unwrap();
    let observe = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut ran = 0_usize;
    corpus::for_each_record_of(&["syslog", "cef"], |r| {
        let Ok(Parsed::Body { span, .. }) = Syslog::new().parse(r.bytes, &mut Fields::new()) else {
            return;
        };
        let body = &r.bytes[span.clone()];
        for tail in [&b"\xff"[..], b""] {
            let message = [&b"CEF:0|"[..], body, tail, b" password=hunter2"].concat();
            if Cef::new()
                .parse(&message, &mut Fields::new())
                .is_ok_and(|p| p != Parsed::NoMatch)
            {
                continue;
            }
            let line = [&r.bytes[..span.start], &message, &r.bytes[span.end..]].concat();
            let cache = LayerCache::new();
            assert!(layers.open(&line, &cache).is_ok(), "{} {tail:?}", r.at());
            for (who, scrubber) in [("all", &s), ("scoped below cef", &below)] {
                report.clear();
                let got = scrubber.scrub_layered_with(&layers, &line, &mut scratch, &mut report);
                assert_eq!(got.as_deref(), Some(M), "{} {who} {tail:?}", r.at());
                let malformed = report.count(FIELD_RULE, FindKind::Malformed);
                assert_eq!(malformed, 1, "{} {who} {tail:?}", r.at());
            }
            report.clear();
            let got = observe.scrub_layered_with(&layers, &line, &mut scratch, &mut report);
            assert_eq!(got, None, "{} observe {tail:?}", r.at());
            let malformed = report.count(FIELD_RULE, FindKind::Malformed);
            assert_eq!(malformed, 1, "{} observe {tail:?}", r.at());
            ran += 1;
        }
    });
    assert!(ran > 2_000, "only {ran} lines");
}

/// A lookup opens a mounted field from its bytes, as the walk does, so a
/// lookup before a scrub changes nothing. Every real syslog line, its message
/// made a CEF record holding a byte that isn't UTF-8 and a password, goes
/// through `syslog > field("message"):cef` lookup first and walk first. A CEF
/// record that reads scrubs alike both ways and one that doesn't fails closed
/// both ways, observe included.
#[cfg(all(feature = "parse", feature = "format-syslog", feature = "format-cef"))]
#[test]
fn a_lookup_opens_a_mounted_field_as_the_walk_does() {
    use std::borrow::Cow;

    use crate::sub::scrub::format;
    use crate::sub::scrub::format::cef::Cef;
    use crate::sub::scrub::format::syslog::Syslog;
    use crate::sub::scrub::parse::{Fields, Parsed, Parser, Parsers};
    use crate::sub::scrub::record::{LayerCache, LayerPlan, Miss, Record};
    use crate::sub::scrub::shared_tests::corpus;

    const M: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    let layers = LayerPlan::from_chain(r#"syslog > field("message"):cef"#, &registry).unwrap();
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let observe = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap();
    let (mut read, mut broken) = (0_usize, 0_usize);
    corpus::for_each_record_of(&["syslog", "cef"], |r| {
        let Ok(Parsed::Body { span, .. }) = Syslog::new().parse(r.bytes, &mut Fields::new()) else {
            return;
        };
        let body = &r.bytes[span.clone()];
        let mut valid = b"CEF:0|grippo|test|1|100|login|5|msg=".to_vec();
        for &b in body {
            if matches!(b, b'\\' | b'=') {
                valid.push(b'\\');
            }
            valid.push(b);
        }
        valid.extend_from_slice(b"\xff password=hunter2");
        let short = [&b"CEF:0|"[..], body, b"\xff password=hunter2"].concat();
        for (message, reads) in [(valid, true), (short, false)] {
            let parsed = Cef::new()
                .parse(&message, &mut Fields::new())
                .is_ok_and(|p| p != Parsed::NoMatch);
            if parsed != reads {
                continue;
            }
            let line = [&r.bytes[..span.start], &message, &r.bytes[span.end..]].concat();
            for (who, scrubber) in [("redact", &s), ("observe", &observe)] {
                let run = |lookup_first: bool| {
                    let cache = LayerCache::new();
                    let layered = layers.open(&line, &cache).unwrap();
                    let find = || {
                        let at = layered.find(&["message", "password"])?;
                        layered.text(at).map(Cow::into_owned)
                    };
                    let before = lookup_first.then(find);
                    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
                    let mut masked = Vec::new();
                    let done =
                        scrubber.scrub_record_with(layered, &mut scratch, &mut report, |_, out| {
                            masked.push(out);
                        });
                    let found = before.unwrap_or_else(find);
                    let counts: Vec<_> = report
                        .entries()
                        .map(|e| (e.rule.to_owned(), e.kind, e.count))
                        .collect();
                    (done, masked, counts, found)
                };
                let (lookup, walk) = (run(true), run(false));
                assert_eq!(lookup, walk, "{} {who} reads {reads}", r.at());
                let (done, masked, counts, found) = walk;
                if reads {
                    assert_eq!(done, Ok(()), "{} {who}", r.at());
                    assert_eq!(found.as_deref(), Ok("hunter2"), "{} {who}", r.at());
                    assert!(!counts.is_empty(), "{} {who}", r.at());
                    assert!(
                        who == "observe" || masked.contains(&M.to_vec()),
                        "{}",
                        r.at()
                    );
                } else {
                    assert_eq!(done, Err(Miss::Malformed), "{} {who}", r.at());
                    assert!(masked.is_empty(), "{} {who}", r.at());
                }
            }
            if reads {
                read += 1;
            } else {
                broken += 1;
            }
        }
    });
    assert!(
        read > 1_000 && broken > 1_000,
        "{read} read, {broken} broken"
    );
}

/// A find at the end of 1 KB of clean text is still masked, whatever layer
/// finds it: in a JSON line's last value, in place and as a copy, and in the
/// plain text. The clean run gives every quick check its chance to rule the
/// text out early.
#[test]
fn a_find_after_a_long_clean_run_is_masked() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let pat = format!("ghp_{run}");
    let rows: [(&str, &str, &str); 6] = [
        ("secret", &pat, "[GITHUB_PAT_REDACTED]"),
        ("pair", "password=hunter2", "[CREDENTIAL_FIELD_REDACTED]"),
        (
            "bearer",
            "Authorization: Bearer abc.def",
            "[CREDENTIAL_FIELD_REDACTED]",
        ),
        (
            "url",
            "postgres://svc:hunter2@db:5432/app",
            "[CREDENTIAL_FIELD_REDACTED]",
        ),
        ("email", "mail alice@example.com", "[EMAIL_REDACTED]"),
        ("card", "card 4111 1111 1111 1111", "[CREDIT_CARD_REDACTED]"),
    ];
    let clean = "flushed batch to the sink ok ".repeat(36);
    for (name, find, token) in rows {
        let message = format!("{clean}{find}");
        report.clear();
        let text = s
            .scrub_text_with(message.as_bytes(), &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{name}: text missed"));
        let text = String::from_utf8(text).unwrap();
        assert!(
            text.starts_with(&clean) && text.contains(token),
            "{name}: {text}"
        );
        let mut fields = serde_json::Map::new();
        for n in 0..24 {
            fields.insert(format!("attr_{n}"), format!("value {n} ok").into());
        }
        fields.insert("zz_msg".to_owned(), message.into());
        let line = serde_json::to_vec(&fields).unwrap();
        assert!(line.len() > 1024, "{name}: {}", line.len());
        report.clear();
        let copy = s
            .scrub_json_with(&line, &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{name}: line missed"));
        let mut in_place = JsonBytes(line.clone());
        report.clear();
        assert!(
            s.scrub_in_place_with(&mut in_place, &mut scratch, &mut report),
            "{name}"
        );
        assert_eq!(in_place.0, copy, "{name}");
        let got: serde_json::Value = serde_json::from_slice(&copy).unwrap();
        let masked = got["zz_msg"].as_str().unwrap();
        assert!(
            masked.starts_with(&clean) && masked.contains(token),
            "{name}: {masked}"
        );
        assert!(!masked.contains(find), "{name}: {masked}");
        assert_eq!(got["attr_23"], "value 23 ok", "{name}");
    }
}

/// What a text scrub writes for `input`, `input` itself when it changes nothing.
fn text_scrubbed(s: &Scrubber, input: &str) -> String {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    s.scrub_text_with(input.as_bytes(), &mut scratch, &mut report)
        .map_or_else(|| input.to_owned(), |b| String::from_utf8(b).unwrap())
}

/// A card is found after a word of a script written without spaces, in
/// full-width and Arabic-Indic digits, and after a card word in that script.
/// A run with an ASCII letter beside it, one that fails Luhn, or one with
/// characters that print nothing between its digits is no card.
#[test]
fn a_card_is_found_after_cjk_text_and_in_its_digits() {
    const CARD: &str = "[CREDIT_CARD_REDACTED]";
    let s = Scrubber::bundled().unwrap();
    let in_script = |zero: u32, text: &str| -> String {
        text.chars()
            .map(|c| {
                c.to_digit(10)
                    .map_or(c, |d| char::from_u32(zero + d).unwrap())
            })
            .collect()
    };
    let mut rows: Vec<(String, String)> = vec![
        ("card 4111 1111 1111 1111".into(), format!("card {CARD}")),
        (
            "\u{5361}\u{53f7}4111111111111111".into(),
            format!("\u{5361}\u{53f7}{CARD}"),
        ),
        (
            "\u{5361}\u{53f7}4111 1111 1111 1111".into(),
            format!("\u{5361}\u{53f7}{CARD}"),
        ),
        (
            "\u{4fe1}\u{7528}\u{5361} 4111111111111111".into(),
            format!("\u{4fe1}\u{7528}\u{5361} {CARD}"),
        ),
        (
            "\u{41a}\u{430}\u{440}\u{442}\u{430} 4111111111111111".into(),
            format!("\u{41a}\u{430}\u{440}\u{442}\u{430} {CARD}"),
        ),
        ("\u{e9}4111 1111 1111 1111".into(), format!("\u{e9}{CARD}")),
        (
            "4111 1111 1111 1111\u{3067}\u{3059}".into(),
            format!("{CARD}\u{3067}\u{3059}"),
        ),
    ];
    for zero in [0xff10, 0x660, 0x6f0] {
        rows.push((
            format!("card {}", in_script(zero, "4111 1111 1111 1111")),
            format!("card {CARD}"),
        ));
    }
    for (text, want) in rows {
        assert_eq!(text_scrubbed(&s, &text), want, "{text:?}");
    }
    for text in [
        "card 4111\u{200b}1111\u{200b}1111\u{200b}1111",
        "\u{5361}\u{53f7}4111111111111112",
        "ab4111 1111 1111 1111",
        "card 4111 1111 1111 1111a",
        "\u{5361}4111111111111111",
    ] {
        assert_eq!(text_scrubbed(&s, text), text, "{text:?}");
    }
}

/// A trailing `\r`, as a CRLF writer, docker's json-file and journald leave
/// on a record, ends a value as a space does, in each layer and in the text
/// and field entry points.
#[test]
fn a_carriage_return_after_a_find_ends_it_in_every_layer() {
    let s = Scrubber::bundled().unwrap();
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let pat = format!("ghp_{run}");
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    for end in ["\r", "\r\r", "\r\n", "\r\r\n"] {
        let rows = [
            (
                format!("token {pat}{end}"),
                format!("token [GITHUB_PAT_REDACTED]{end}"),
            ),
            (
                format!("password=hunter2{end}"),
                format!("password={mask}{end}"),
            ),
            (
                format!("password: hunter2{end}"),
                format!("password: {mask}{end}"),
            ),
            (
                format!("{{\"password\": \"hunter2\"}}{end}"),
                format!("{{\"password\": \"{mask}\"}}{end}"),
            ),
            (
                format!("Authorization: Bearer abc.def{end}"),
                format!("Authorization: {mask}{end}"),
            ),
            (
                format!("card 4111 1111 1111 1111{end}"),
                format!("card [CREDIT_CARD_REDACTED]{end}"),
            ),
            (
                format!("mail alice@example.com{end}"),
                format!("mail [EMAIL_REDACTED]{end}"),
            ),
        ];
        for (text, want) in rows {
            assert_eq!(text_scrubbed(&s, &text), want, "{text:?}");
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let field = s.scrub_field_with(&["msg"], text.as_bytes(), &mut scratch, &mut report);
            assert_eq!(
                field.map(|b| String::from_utf8(b).unwrap()),
                Some(want),
                "field {text:?}"
            );
        }
        // Under a credential name the whole value goes, a `\r` with it.
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let value = format!("hunter2{end}");
        let got = s.scrub_field_with(&["password"], value.as_bytes(), &mut scratch, &mut report);
        assert_eq!(got, Some(mask.as_bytes().to_vec()), "{end:?}");
    }
}

/// A connection id such as `CID-72` labels a connection, not a card code, so
/// the two lines of a VPN server's log that hold one pass unchanged. Under a
/// card-code label the same line masks the word after it.
#[test]
fn a_connection_id_is_not_a_card_code() {
    use crate::sub::scrub::shared_tests::corpus;
    let Some((_, _, bytes)) = corpus::files("mixed")
        .into_iter()
        .find(|(_, file, _)| file.path.ends_with("logs/softethervpn"))
    else {
        return;
    };
    let s = Scrubber::bundled().unwrap();
    let mut seen = Vec::new();
    for (n, line) in corpus::lines(&bytes) {
        let line = String::from_utf8_lossy(line);
        if !line.contains("Connection \"CID-") {
            continue;
        }
        seen.push(n);
        assert_eq!(scrub(&s, &line).0, None, "line {n}");
        let card = line.replacen("\"CID-", "\"cvc-", 1);
        let want = card.replacen(": User ", ": [CREDENTIAL_FIELD_REDACTED] ", 1);
        assert_eq!(scrub(&s, &card).0, Some(want), "line {n}");
    }
    assert_eq!(seen, [3, 7]);
}

/// Terms in other scripts mask a pair in text and a field, in each case.
#[test]
fn credential_terms_in_any_script_mask_in_every_layer() {
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    let terms = field::CredentialMatcher::new([
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{5bc6}\u{7801}",
        "geheim",
    ])
    .unwrap();
    let custom = ScrubRules::new(&RuleConfig::default())
        .and_then(|rules| rules.policy().credential_terms(terms).build())
        .unwrap();
    let (mut scratch, mut report) = (custom.scratch(), custom.report());
    for name in [
        "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
        "\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}",
        "\u{5bc6}\u{7801}",
        "geheim",
        "GEHEIM",
    ] {
        assert_eq!(
            text_scrubbed(&custom, &format!("{name}=hunter2Zx9 end")),
            format!("{name}={mask} end"),
            "{name}"
        );
        let got = custom.scrub_field_with(&[name], b"hunter2Zx9", &mut scratch, &mut report);
        assert_eq!(got, Some(mask.as_bytes().to_vec()), "{name}");
        #[cfg(feature = "scrub-json")]
        {
            let mut record = serde_json::Map::new();
            record.insert(name.to_owned(), "hunter2Zx9".into());
            let mut value = serde_json::Value::Object(record);
            assert!(
                custom.scrub_value_with(&mut value, &mut scratch, &mut report),
                "{name}"
            );
            assert_eq!(value[name], mask, "{name}");
        }
    }
}

/// A raw JSON record with an escaped key spells the key as the parser does.
#[test]
fn a_raw_json_record_with_an_escaped_key_masks_its_value() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let got = s
        .scrub_json_with(
            b"{\"p\\u0061ssword\": \"hunter2Zx9\", \"n\": 1}",
            &mut scratch,
            &mut report,
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        "{\"p\\u0061ssword\": \"[CREDENTIAL_FIELD_REDACTED]\", \"n\": 1}"
    );
}

/// A walk of a plain record says nothing of the text scrubbed after it: the
/// text layer still reads a character past ASCII, an escape and a colour code.
#[test]
fn a_plain_record_leaves_no_word_that_later_text_is_plain() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for record in [
        &br#"{"msg":"ok"}"#[..],
        br#"{"password":"hunter2Zx9"}"#,
        b"not json",
    ] {
        let _ = s.scrub_json_with(record, &mut scratch, &mut report);
        for (text, secret) in [
            ("password\u{ff1a}hunter2Zx9 end", "hunter2Zx9"),
            ("password\x1b[0m=hunter2Zx9 end", "hunter2Zx9"),
            ("card 4111 1111 1111 1111", "1111"),
        ] {
            let out = s
                .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                .map(String::from_utf8)
                .transpose()
                .unwrap();
            assert!(out.is_some_and(|o| !o.contains(secret)), "{text:?}");
        }
    }
    // A record that isn't plain reads as the text layer reads it.
    let got = s
        .scrub_json_with(
            "{\"msg\":\"password\u{ff1a}hunter2Zx9 end\"}".as_bytes(),
            &mut scratch,
            &mut report,
        )
        .unwrap();
    assert!(!String::from_utf8(got).unwrap().contains("hunter2Zx9"));
}

/// The fast path for plain ASCII held to the general paths: each input scrubs to
/// the same bytes with the same report whether texts are read as plain or not.
mod plain_paths {
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::*;
    use crate::sub::scrub::scrub::field::with_plain_off;

    static SCRUBBER: LazyLock<Scrubber> = LazyLock::new(|| Scrubber::bundled().unwrap());

    /// What a scrub returns and counts, in a form two runs can be compared in.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        out: Option<Vec<u8>>,
        changed: bool,
        counts: Vec<String>,
    }

    fn seen(out: Option<Vec<u8>>, report: &Report) -> Seen {
        Seen {
            out,
            changed: report.changed(),
            counts: report
                .entries()
                .map(|e| format!("{} {:?} {:?} {}", e.rule, e.layer, e.kind, e.count))
                .collect(),
        }
    }

    thread_local! {
        /// A scratch and report kept across inputs, as a pipeline keeps them.
        static RIG: std::cell::RefCell<(ScrubScratch, Report)> = std::cell::RefCell::new({
            let s = &*SCRUBBER;
            (s.scratch(), s.report())
        });
    }

    fn text(input: &[u8]) -> Seen {
        RIG.with_borrow_mut(|(scratch, report)| {
            report.clear();
            let out = SCRUBBER.scrub_text_with(input, scratch, report);
            seen(out, report)
        })
    }

    fn json(input: &[u8]) -> Seen {
        RIG.with_borrow_mut(|(scratch, report)| {
            report.clear();
            let out = SCRUBBER.scrub_json_with(input, scratch, report);
            seen(out, report)
        })
    }

    /// `input` as text and as a JSON record, each read both ways.
    fn same_both_ways(input: &[u8]) {
        for (name, run) in [("text", text as fn(&[u8]) -> Seen), ("json", json)] {
            let fast = run(input);
            let general = with_plain_off(|| run(input));
            assert_eq!(
                fast,
                general,
                "{name}: {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    /// Pieces a scrub reads: credentials, separators, a card, an email, escapes and other scripts.
    const PIECES: &[&str] = &[
        "password",
        "token",
        "api_key",
        "Authorization",
        "=",
        ":",
        " ",
        "  ",
        "\"",
        "{",
        "}",
        ",",
        "hunter2Zx9",
        "ghp_",
        "abcdefghijklmnopqrstuvwxyz0123456789",
        "4111 1111 1111 1111",
        "card ",
        "alice@example.com",
        "%3D",
        "=>",
        ":=",
        "\\",
        "\\\\",
        "\\u0061",
        "\x1b[1m",
        "\x1b[0m",
        "\u{e9}",
        "\u{ff1a}",
        "\u{200b}",
        "\u{5bc6}\u{7801}",
        "Bearer ",
        "?sig=",
        "&",
        "://u:p@h/",
        "\r",
        "\n",
    ];

    /// Lengths around the edges of a block, an 8-byte word and a vector scan.
    const LENGTHS: &[usize] = &[0, 1, 8, 9, 31, 32, 33, 63, 64, 65, 66, 127, 128, 129, 130];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(6_000))]

        #[test]
        fn arbitrary_bytes_scrub_the_same(input in proptest::collection::vec(any::<u8>(), 0..300)) {
            same_both_ways(&input);
        }

        #[test]
        fn pieces_of_a_log_line_scrub_the_same(
            pieces in proptest::collection::vec(proptest::sample::select(PIECES.to_vec()), 0..40)
        ) {
            same_both_ways(pieces.concat().as_bytes());
        }

        /// Names and values of a record, each plain or not, in any mix.
        #[test]
        fn json_records_whose_names_and_values_differ_in_plainness_scrub_the_same(
            members in proptest::collection::vec(
                (
                    proptest::sample::select(vec![
                        "msg", "password", "token", "api_key", "note", "attr_1", "caf\u{e9}",
                        "p\u{e4}ssword", "password\u{200b}", "\u{5bc6}\u{7801}",
                        "p\\u0061ssword", "a\\\\b", "x\\\"y",
                    ]),
                    proptest::sample::select(vec![
                        "\"hunter2Zx9\"", "\"ok\"", "\"2026-12-01T10:00:00Z\"",
                        "\"password=hunter2Zx9 end\"", "\"caf\\u00e9\"", "\"caf\u{e9}\"",
                        "\"x\\ty\"", "\"\\u001b[1mpassword=hunter2Zx9\"", "\"p\\u0061ssword: x\"",
                        "\"card 4111 1111 1111 1111\"", "\"\\u5bc6\\u7801=hunter2Zx9\"",
                        "1", "true", "null", "[1,\"a\"]", "{\"a\":\"b\"}", "\"\"",
                    ]),
                ),
                0..12,
            )
        ) {
            let body: Vec<String> = members.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
            same_both_ways(format!("{{{}}}", body.join(",")).as_bytes());
        }
    }

    /// One odd byte, a character past ASCII, a backslash or an ESC, at every place in a
    /// line of every length around a block edge, in text and as a JSON value or name.
    #[test]
    fn one_odd_byte_at_every_place_scrubs_the_same() {
        let filler = "password=hunter2Zx9 card 4111 1111 1111 1111 mail a@b.co token: abc ";
        let odd: &[&[u8]] = &[
            b"\\",
            b"\x1b",
            b"\xc3\xa9",
            b"\xef\xbc\x9a",
            b"\x80",
            b"\xff",
            b"%",
            b":",
            b"\"",
            b"\xe2\x80\x8b",
        ];
        let mut cases = 0;
        for &len in LENGTHS {
            let base: Vec<u8> = filler.bytes().cycle().take(len).collect();
            for at in 0..=len {
                for bytes in odd {
                    let mut line = base[..at].to_vec();
                    line.extend_from_slice(bytes);
                    line.extend_from_slice(&base[at..]);
                    same_both_ways(&line);
                    // The same line as a JSON value, and as a JSON name.
                    if let Ok(line) = String::from_utf8(line) {
                        let escaped = serde_json::to_string(&line).unwrap();
                        same_both_ways(format!("{{\"msg\":{escaped},\"n\":1}}").as_bytes());
                        same_both_ways(format!("{{{escaped}:\"hunter2Zx9\"}}").as_bytes());
                        // And with the odd byte left raw, as a producer that doesn't escape writes it.
                        let raw = line.replace(['\\', '"'], "_");
                        same_both_ways(format!("{{\"msg\":\"{raw}\"}}").as_bytes());
                    }
                    cases += 6;
                }
            }
        }
        assert!(cases > 40_000, "{cases}");
    }

    /// Every line of the scrub corpus and the naughty strings, as text and as a record.
    #[test]
    fn corpus_lines_scrub_the_same() {
        use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
        let tags = [
            "syslog", "cef", "leef", "kv", "mixed", "access", "text", "csv", "tsv", "json",
            "ndjson", "naughty", "xml", "http",
        ];
        let n = for_each_record_of(&tags, |r| same_both_ways(r.bytes));
        assert!(n > 100, "{n}");
    }
}

/// Two cards that share digits, the first the stopword or regex exempts: the other
/// is masked, since an exemption for one card never reaches a card that overlaps it.
#[test]
fn an_allowlist_for_one_of_two_overlapping_cards_leaves_the_other_masked() {
    let text = "card 3340 9124 0063 4548 9800";
    for (allow, exempt_first) in [
        (
            AllowlistConfig {
                stopwords: vec!["3340".to_owned()],
                ..AllowlistConfig::default()
            },
            true,
        ),
        (
            AllowlistConfig {
                regexes: vec!["^3340".to_owned()],
                ..AllowlistConfig::default()
            },
            true,
        ),
        (
            AllowlistConfig {
                stopwords: vec!["9800".to_owned()],
                ..AllowlistConfig::default()
            },
            false,
        ),
    ] {
        // Two cards in one run of groups read as digit columns too.
        let s = card_scrubber(allow, false);
        let out = text_scrubbed(&s, text);
        assert!(out.contains("[CREDIT_CARD_REDACTED]"), "{out}");
        // Every group of the card the allowlist doesn't name is gone.
        let masked: &[&str] = if exempt_first {
            &["9124", "0063", "4548", "9800"]
        } else {
            &["3340", "9124", "0063", "4548"]
        };
        for group in masked {
            assert!(!out.contains(group), "{group}: {out}");
        }
    }
}

/// A scrubber over the default rules whose credit card allowlist is `allow`, and
/// that counts the card finds instead of masking them when `observe` is set.
fn card_scrubber(allow: AllowlistConfig, observe: bool) -> Scrubber {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let mut b = rules
        .policy()
        .log_fp(LogFp::ALL)
        .allow_rules(["credit-card"], allow);
    if observe {
        b = b.observe_rules(["credit-card"]);
    }
    b.build().unwrap()
}

/// A card inside a longer confirmed one is judged on its own: with the longer one
/// exempt, the shorter is masked, whether or not the older reading could see it.
#[test]
fn a_card_inside_an_exempt_longer_card_is_masked() {
    let exempt_long = AllowlistConfig {
        stopwords: vec!["1111 3".to_owned()],
        ..AllowlistConfig::default()
    };
    let s = card_scrubber(exempt_long, false);
    for text in [
        "card 4111 1111 1111 1111 3",
        "\u{5361}\u{53f7}4111 1111 1111 1111 3",
        "\u{e9}4111 1111 1111 1111 3 card",
    ] {
        let out = text_scrubbed(&s, text);
        assert!(out.contains("[CREDIT_CARD_REDACTED]"), "{text:?}: {out:?}");
        assert!(!out.contains("4111"), "{text:?}: {out:?}");
    }
}

/// Under observe an exempt card inside an observed span is still counted as exempt:
/// nothing was masked over it.
#[test]
fn observe_counts_an_exempt_card_inside_an_observed_span() {
    let exempt_short = AllowlistConfig {
        regexes: vec!["^4111 1111 1111 1111$".to_owned()],
        ..AllowlistConfig::default()
    };
    let s = card_scrubber(exempt_short, true);
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let out = s.scrub_text_with(b"card 4111 1111 1111 1111 3", &mut scratch, &mut report);
    assert_eq!(out, None);
    assert_eq!(report.count("credit-card", FindKind::Observed), 1);
    assert_eq!(report.count("credit-card", FindKind::AllowlistedValue), 1);
}

/// `make(n)` scrubs in time that grows with `n`, not with its square. Units grow 32
/// times, so linear work costs 32 times as much and quadratic 1,024 times, and the
/// bound is 256 times. Short and long runs alternate and each keeps its fastest of
/// five, so a stall on a shared host slows neither.
pub(super) fn scrubs_in_linear_time(s: &Scrubber, make: impl Fn(usize) -> String) {
    let (mut scratch, mut report) = (s.scratch(), s.report());
    linear_time(250, make, |text| {
        report.clear();
        let _ = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
    });
}

/// `run` over `make(n)` takes time that grows with `n`, not with its square,
/// from `n` at `units` to 32 times that, as [`scrubs_in_linear_time`] holds.
pub(super) fn linear_time(units: usize, make: impl Fn(usize) -> String, mut run: impl FnMut(&str)) {
    use std::time::{Duration, Instant};
    const FACTOR: usize = 32;
    const BOUND: u32 = 256;
    const FLOOR: Duration = Duration::from_millis(5);
    let (short, long) = (make(units), make(units * FACTOR));
    let mut time = |text: &str| {
        let start = Instant::now();
        run(text);
        start.elapsed()
    };
    let (mut fast, mut slow) = (Duration::MAX, Duration::MAX);
    for _ in 0..5 {
        fast = fast.min(time(&short));
        slow = slow.min(time(&long));
    }
    assert!(
        slow < fast.max(FLOOR) * BOUND,
        "{FACTOR}x the input took {slow:?} against {fast:?}"
    );
}

/// `run` over `make(2 * n)` takes under 2.5 times the instructions it takes over `make(n)`: twice
/// for linear work, four times for quadratic. Where none can be counted it is timed, as
/// [`linear_time`] holds.
fn linear_work(n: usize, make: impl Fn(usize) -> String, mut run: impl FnMut(&str)) {
    let (half, whole) = (make(n), make(2 * n));
    // The first run builds what later ones share.
    run(&half);
    let mut count = |text: &str| grippo_testkit::instructions::user_instructions(|| run(text));
    match (count(&half), count(&whole)) {
        (Ok(half), Ok(whole)) => assert!(
            whole * 2 < half * 5,
            "{whole} instructions against {half} at half the size"
        ),
        _ => linear_time(n / 4, make, run),
    }
}

/// A key holding the whole word `headers` masks what it holds, a letter past ASCII beside it being
/// none of the word's.
#[test]
fn a_key_holding_the_word_headers_masks_each_header() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    for (key, masks) in [
        ("\u{8bf7}\u{6c42}headers", true),
        ("\u{e9}headers", true),
        ("Headers\u{e9}", true),
        ("v2Headers", true),
        ("HEADERSET", false),
        ("myheaders", false),
    ] {
        let out = s.scrub_json(format!(r#"{{"{key}":{{"Host":"db1"}}}}"#).as_bytes());
        assert_eq!(out.is_some(), masks, "{key}");
    }
}

/// A string of JSON after curl's `-u` masks in a list walked into for an exception, as text there
/// does.
#[test]
fn a_json_string_curl_takes_as_a_user_masks_beside_an_exception() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let s = rules.policy().except_fields(["password.note"]);
    let out = s.build().unwrap();
    let out = out.scrub_json(br#"{"password":["curl","-u","{\"k\":\"hunter2\"}"]}"#);
    let want = format!(r#"{{"password":["{M}","{M}","{M}"]}}"#);
    assert_eq!(String::from_utf8(out.unwrap()).unwrap(), want);
}

/// A value an exception keeps by its sibling's name stays, whether or not another string of the
/// document holds JSON.
#[cfg(feature = "xml")]
#[test]
fn json_in_a_document_leaves_an_exception_by_a_siblings_name() {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let s = rules.policy().except_fields(["r.e.password"]).build();
    let s = s.unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for held in ["x", r#"{"a":1}"#] {
        let doc = |text: &str| {
            format!(
                "<r><m>{held}</m><e><name>password</name> password={text}<value>hunter2</value></e></r>"
            )
        };
        let out = s.scrub_xml_with(doc("").as_bytes(), &mut scratch, &mut report);
        let want = doc("[CREDENTIAL_FIELD_REDACTED]");
        assert_eq!(String::from_utf8(out.unwrap()).unwrap(), want);
    }
}

/// A layered record that is the mask alone is rejected and left, and counted.
#[cfg(all(feature = "parse", feature = "format-cef"))]
#[test]
fn a_rejected_record_that_is_the_mask_counts() {
    use crate::format::Formats;
    use crate::sub::scrub::record::LayerPlan;

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let plan = LayerPlan::from_chain("cef", &Formats::stock()).unwrap();
    let mask = b"[CREDENTIAL_FIELD_REDACTED]";
    let out = s.scrub_layered_with(&plan, mask, &mut scratch, &mut report);
    assert_eq!(out, None);
    assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 1);
    assert!(!report.changed());
}

/// A record of many labels reads each member once, not once a label.
#[test]
fn a_record_of_many_labels_scrubs_in_linear_time() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let labels = |n: usize| {
        let pair = |i| format!(r#""cs{i}Label":"n{i}","cs{i}":"v""#);
        format!("{{{}}}", (0..n).map(pair).collect::<Vec<_>>().join(","))
    };
    linear_work(4_000, labels, |json| {
        report.clear();
        let _ = s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
    });
}

/// A record as many levels deep as it holds values takes twice the work at twice the size, whatever
/// names a value and whatever the policy.
#[test]
fn a_deep_record_of_many_values_scrubs_in_linear_time() {
    #[cfg(feature = "parse")]
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint};

    // What each level opens, then each value.
    let shapes = [
        (r#""a":{"#, r#""k":"v""#),
        (r#""a":{"#, r#""k":1"#),
        (r#""a":{"b":"v","#, r#""api_hash":"v""#),
        (r#""card":{"n":1,"#, r#""n":1"#),
        (r#""name":"x","n":1,"value":{"#, r#""n":1"#),
        (r#""type":"card","n":1,"a":{"#, r#""n":"v""#),
        (r#""password":{"n":1,"#, r#""n":"v""#),
        (r#""name":"password","value":{"n":1,"#, r#""n":"v""#),
    ];
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let policies = [
        rules.policy(),
        rules.policy().except_fields(["a.keep", "x.keep"]),
        rules.policy().except_fields(["a.*", "x.*"]),
        rules.policy().except_fields(["password.password.keep"]),
        rules.policy().except_fields(["password.password.*"]),
        rules.policy().only_fields(["a", "x", "value", "password"]),
        rules.policy().observe_rules([FIELD_RULE]),
    ];
    for s in policies.map(|p| p.build().unwrap()) {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (level, value) in shapes {
            let record = |n: usize| {
                let values = vec![value; n].join(",");
                format!("{{{}{values}{}}}", level.repeat(n), "}".repeat(n))
            };
            let held = |n| serde_json::json!({ "m": record(n) }).to_string();
            let mut scrub = |json: &str| {
                report.clear();
                let _ = s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            };
            linear_work(1_500, record, &mut scrub);
            linear_work(1_500, held, scrub);
            #[cfg(feature = "parse")]
            linear_work(1_500, record, |json| {
                let mut fields = Fields::new();
                fields.field("m", FieldValue::borrowed(json.as_bytes(), Hint::Json));
                report.clear();
                s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
            });
        }
        #[cfg(feature = "xml")]
        linear_work(
            1_500,
            |n| {
                let (open, close) = ("<a>".repeat(n), "</a>".repeat(n));
                format!("{open}{}{close}", "<k>v</k>".repeat(n))
            },
            |xml| {
                let _ = s.scrub_xml_with(xml.as_bytes(), &mut scratch, &mut report);
            },
        );
    }
}

/// A value is read under the last keys above it that reach 512 bytes, from every source.
#[test]
fn a_value_is_read_under_the_nearest_keys() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    // Eight bytes a key with its joining `_`, the last of them the value's parent.
    for (keys, masks) in [(64, true), (65, false)] {
        let mut path = vec!["between"; keys];
        path.insert(0, "card");
        path.push("n");
        let open = format!("{{\"{}\":", path.join("\":{\""));
        let json = format!("{open}4111111111111111{}", "}".repeat(path.len()));
        let out = s.scrub_json(json.as_bytes());
        assert_eq!(out.is_some(), masks, "{keys} keys");
        let out = s.scrub_field_with(&path, b"4111111111111111", &mut scratch, &mut report);
        assert_eq!(out.is_some(), masks, "{keys} keys, one field");
    }
}

/// What a scrub of twice the members asks the allocator for is under 2.5 times as much: twice for
/// linear work, four times for quadratic. The values one sibling's or flag's name is read for
/// share its text, and the values an exemption left read the record's tokens once between them.
#[test]
fn a_record_twice_as_wide_allocates_twice_as_much() {
    use grippo_testkit::alloc::requested_by;
    let s = Scrubber::bundled().unwrap();
    let object = |head: String, n: usize, member: &dyn Fn(usize) -> String| {
        let members: Vec<String> = std::iter::once(head).chain((0..n).map(member)).collect();
        format!("{{{}}}", members.join(","))
    };
    // Written with an escape, so the name is text the scrub decoded, and long as the record is wide.
    let long = |n: usize| format!(r"\u0061{}_password", "a".repeat(8 * n));
    let value = |_: usize| r#""value":"v""#.to_owned();
    let rows: [(&str, usize, &dyn Fn(usize) -> String); 5] = [
        ("name", 1_000, &|n| {
            object(format!(r#""name":"{}""#, long(n)), n, &value)
        }),
        ("kind", 1_000, &|n| {
            object(format!(r#""type":"{}""#, long(n)), n, &value)
        }),
        ("label", 1_000, &|n| {
            let cs1 = |_: usize| r#""cs1":"v""#.to_owned();
            object(format!(r#""cs1Label":"{}""#, long(n)), n, &cs1)
        }),
        ("flag", 1_000, &|n| {
            let items = r#""v","#.repeat(n);
            format!("{{\"argv\":[\"--{}\",\"v\",{items}\"v\"]}}", long(n))
        }),
        ("held", 8_000, &|n| {
            let member = |i: usize| match i % 2 {
                0 => format!(r#""g{i}":"chacha20-poly1305@openssh.com""#),
                _ => format!(r#""g{i}":"GB82WEST12345698765432""#),
            };
            object(r#""n":1"#.to_owned(), n, &member)
        }),
    ];
    let mut wrong = Vec::new();
    for (what, n, make) in rows {
        let asked = |n: usize| {
            let (json, mut report) = (make(n), s.report());
            let mut scratch = s.scratch();
            let scrub = || s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            let (out, asked) = requested_by(scrub);
            assert!(out.is_some(), "{what}");
            asked
        };
        let (half, whole) = (asked(n / 2), asked(n));
        if whole * 2 >= half * 5 {
            wrong.push(format!("{what}: {whole} bytes against {half}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A row of digit columns is read once for every card in it, so rows of 1K
/// and 32K columns take linear time.
#[test]
fn a_wide_row_of_digit_columns_scrubs_in_linear_time() {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    for policy in [
        rules.policy(),
        rules.policy().skip_log_fp([LogFp::DigitColumns]),
    ] {
        let s = policy.build().unwrap();
        scrubs_in_linear_time(&s, |n| {
            format!("Fan speeds ( {})", "4111 1111 1111 1111 ".repeat(n))
        });
    }
}

/// A long row of dash-separated digit groups, where each card candidate
/// could read out to a GUID or a SID, scrubs in linear time: a GUID is read
/// no further than its 36 bytes, and a SID's bounds once a row.
#[test]
fn a_long_dash_separated_digit_row_scrubs_in_linear_time() {
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    for policy in [
        rules.policy(),
        rules.policy().skip_log_fp([LogFp::DigitColumns]),
    ] {
        let s = policy.build().unwrap();
        scrubs_in_linear_time(&s, |n| format!("ids {}", "4111-1111-1111-1111-".repeat(n)));
        scrubs_in_linear_time(&s, |n| {
            format!("S-1-5-21-{}1001", "4111-1111-1111-1111-".repeat(n))
        });
    }
}

/// Many cards on one line, each judged against the allowlists, take linear time.
#[test]
fn many_cards_on_one_line_scrub_in_linear_time() {
    let s = card_scrubber(
        AllowlistConfig {
            stopwords: vec!["zzzz".to_owned()],
            ..AllowlistConfig::default()
        },
        false,
    );
    scrubs_in_linear_time(&s, |n| "card 4111 1111 1111 1111 ".repeat(n));
}

/// Many encoded at signs that start no address take linear time: each local
/// part is read back only to the escape before it.
#[test]
fn many_encoded_signs_with_no_address_scrub_in_linear_time() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    scrubs_in_linear_time(&s, |n| "a%40".repeat(n));
    scrubs_in_linear_time(&s, |n| "a%2Bb%2540".repeat(n));
    scrubs_in_linear_time(&s, |n| "%3Ca%40".repeat(n));
}

/// Many exempt cards, each inside a card that is masked, take linear time.
#[test]
fn many_exempt_cards_inside_masked_ones_scrub_in_linear_time() {
    let s = card_scrubber(
        AllowlistConfig {
            regexes: vec!["^4111 1111 1111 1111$".to_owned()],
            ..AllowlistConfig::default()
        },
        false,
    );
    scrubs_in_linear_time(&s, |n| "card 4111 1111 1111 1111 3\n".repeat(n));
}

/// Many cards on one line, with an allowlist whose regex reads the whole line and
/// never matches, take linear time: the line is read once, not once a card.
#[test]
fn many_cards_on_one_line_with_a_line_regex_scrub_in_linear_time() {
    let s = card_scrubber(
        AllowlistConfig {
            regexes: vec!["nevermatches[0-9]{9}".to_owned()],
            regex_target: Some("line".to_owned()),
            ..AllowlistConfig::default()
        },
        false,
    );
    scrubs_in_linear_time(&s, |n| "card 4111 1111 1111 1111 ".repeat(n));
}

/// Names the text and PII layers change: masked in place where the record
/// can write text, failed closed where it can't or where two names of one
/// object would read the same, counted as a value's finds are, and left as
/// they are when scrubbed again.
#[cfg(all(feature = "scrub-json", feature = "parse", feature = "xml"))]
mod names {
    use serde_json::{Value, json};

    use super::{counts, scrubbed_three_ways};
    use crate::sub::scrub::format;
    use crate::sub::scrub::parse::{FieldSink, FieldValue, Fields, Hint, Parsers, Resolve};
    use crate::sub::scrub::record::LayerPlan;
    use crate::sub::scrub::scrub::{
        FIELD_RULE, FindKind, HashKey, Redaction, RuleConfig, ScrubRules, Scrubber,
    };

    const MASK: &str = "[CREDENTIAL_FIELD_REDACTED]";

    fn scrubber(redaction: Redaction) -> Scrubber {
        ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| rules.policy().redaction(redaction).build())
            .unwrap()
    }

    /// What the layers write over `text` on its own, and what they count.
    fn masked(s: &Scrubber, text: &str) -> (String, Vec<(String, String)>) {
        let mut report = s.report();
        let out = s.scrub_text_with(text.as_bytes(), &mut s.scratch(), &mut report);
        (String::from_utf8(out.unwrap()).unwrap(), counts(&report))
    }

    fn rows(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter()
            .map(|(rule, row)| ((*rule).to_owned(), (*row).to_owned()))
            .collect()
    }

    /// A JSON key the layers change is written as they write it, from a
    /// `serde_json::Value` and raw bytes alike, and counted once.
    #[test]
    fn a_json_key_is_masked_in_place() {
        let s = scrubber(Redaction::Mask);
        let url = "https://admin:s3cret@db.example.net:5432";
        let (url_masked, url_rows) = masked(&s, url);
        assert!(!url_masked.contains("s3cret"), "{url_masked}");
        let email = rows(&[("email", "Pii Redacted 1")]);
        let cases: [(Value, Value, Vec<(String, String)>); 7] = [
            (
                json!({"alice@example.com": {"ms": 3}}),
                json!({"[EMAIL_REDACTED]": {"ms": 3}}),
                email.clone(),
            ),
            (json!({ url: 1 }), json!({ url_masked: 1 }), url_rows),
            (
                json!({"e": [{"bob@example.org": "x", "n": 1}]}),
                json!({"e": [{"[EMAIL_REDACTED]": "x", "n": 1}]}),
                email,
            ),
            // A key below an object replaced whole goes with it, unread.
            (
                json!({"password": {"alice@example.com": 1}}),
                json!({"password": MASK}),
                rows(&[(FIELD_RULE, "Field Redacted 1")]),
            ),
            // Keys there that would read alike collide with nothing.
            (
                json!({"password": {"alice@example.com": 1, "bob@example.org": 2}, "n": "x"}),
                json!({"password": MASK, "n": "x"}),
                rows(&[(FIELD_RULE, "Field Redacted 1")]),
            ),
            (
                json!({"alice@example.com password": {"n": 1}}),
                json!({"[EMAIL_REDACTED] password": MASK}),
                rows(&[
                    (FIELD_RULE, "Field Redacted 1"),
                    ("email", "Pii Redacted 1"),
                ]),
            ),
            // The mask is no key to mask again.
            (
                json!({MASK: 1, "n": 2}),
                json!({MASK: 1, "n": 2}),
                Vec::new(),
            ),
        ];
        for (input, want, want_rows) in cases {
            let (got, got_rows) = scrubbed_three_ways(&s, &input);
            assert_eq!(got, want, "{input}");
            assert_eq!(got_rows, want_rows, "{input}");
            let (again, again_rows) = scrubbed_three_ways(&s, &got);
            assert_eq!(again, got, "{got}");
            assert!(again_rows.is_empty(), "{got}: {again_rows:?}");
        }
    }

    /// Two keys of one object the layers write alike would read as one, so
    /// the record fails closed: every name and value masked, no two names of
    /// an object alike, from raw JSON and from a `Value`. A hashed token keeps
    /// two addresses apart.
    #[test]
    fn two_json_keys_masked_alike_fail_closed() {
        let s = scrubber(Redaction::Mask);
        let key = HashKey::new(*b"names-hash-key-16b").unwrap();
        let hashed = scrubber(Redaction::Hash(key));
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for input in [
            json!({"alice@example.com": 1, "bob@example.org": 2}),
            json!({"[EMAIL_REDACTED]": 1, "bob@example.org": 2}),
            json!({"e": {"alice@example.com": 1, "bob@example.org": 2}, "n": 3}),
        ] {
            let text = input.to_string();
            report.clear();
            let out = s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report);
            let out = out.unwrap();
            let shown = String::from_utf8_lossy(&out);
            assert!(
                super::only_json_masks(text.as_bytes(), &out),
                "{text}: {shown}"
            );
            assert_eq!(
                shown.matches(':').count(),
                text.matches(':').count(),
                "{text}"
            );
            let raw_rows = counts(&report);
            assert_eq!(s.scrub_json(&out), None, "{text}: scrubs again");
            let mut value = input.clone();
            report.clear();
            assert!(s.scrub_value_with(&mut value, &mut scratch, &mut report));
            assert_eq!(
                value,
                serde_json::from_slice::<Value>(&out).unwrap(),
                "{text}"
            );
            assert_eq!(counts(&report), raw_rows, "{text}");
            assert!(!s.scrub_value(&mut value), "{text}: scrubs again");
            let (got, _) = scrubbed_three_ways(&hashed, &input);
            assert!(got.is_object() && !got.to_string().contains('@'), "{got}");
        }
    }

    /// Duplicate keys alike before stay alike renamed, and a wide object's
    /// renamed keys are compared in time that grows with their count.
    #[test]
    fn json_keys_renamed_are_compared_in_one_pass() {
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let dup = r#"{"alice@example.com":1,"alice@example.com":2,"n":3}"#;
        let out = s.scrub_json_with(dup.as_bytes(), &mut scratch, &mut report);
        assert_eq!(
            String::from_utf8(out.unwrap()).unwrap(),
            r#"{"[EMAIL_REDACTED]":1,"[EMAIL_REDACTED]":2,"n":3}"#
        );
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
        let key = HashKey::new(*b"names-hash-key-16b").unwrap();
        let hashed = scrubber(Redaction::Hash(key));
        let wide = |n: usize| {
            let members: Vec<String> = (0..n)
                .map(|i| format!("\"u{i}@example.com\":{i}"))
                .collect();
            format!("{{{}}}", members.join(","))
        };
        let (mut scratch, mut report) = (hashed.scratch(), hashed.report());
        super::linear_time(1_000, wide, |json| {
            report.clear();
            let out = hashed.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some_and(|o| !o.contains(&b'@')));
        });
        // Under an exception each member looks up the key it had, once.
        let key = HashKey::new(*b"names-hash-key-16b").unwrap();
        let excepted = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| {
                let policy = rules.policy().redaction(Redaction::Hash(key));
                policy.except_fields(["host"]).build()
            })
            .unwrap();
        let mut scratch = excepted.scratch();
        super::linear_work(4_000, wide, |json| {
            let mut record: Value = serde_json::from_str(json).unwrap();
            report.clear();
            assert!(excepted.scrub_value_with(&mut record, &mut scratch, &mut report));
        });
    }

    /// A secret key below an object replaced whole goes with it, unread, so
    /// the record doesn't fail closed and its other fields keep their values.
    /// Beside the object, the same key fails it closed.
    #[test]
    fn a_secret_key_below_an_object_replaced_whole_fails_nothing() {
        let rules = "[[rules]]\nid = \"anchored\"\nregex = '''^sk_live_[a-z0-9]{8}$'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rules).unwrap()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut fields = Fields::new();
        let rows: &[(&str, &[u8])] = &[
            ("password.sk_live_abcd1234", b"1"),
            ("password.n", b"2"),
            ("host", b"web1"),
        ];
        for (name, bytes) in rows {
            fields.field(name, FieldValue::borrowed(bytes, Hint::Text));
        }
        assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        let got: Vec<(&str, &[u8])> = super::field_pairs(&fields);
        assert_eq!(got, [("password", MASK.as_bytes()), ("host", &b"web1"[..])]);
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
        let json = r#"{"password":{"sk_live_abcd1234":1},"host":"web1"}"#;
        report.clear();
        let out = s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
        assert_eq!(
            String::from_utf8(out.unwrap()).unwrap(),
            format!(r#"{{"password":"{MASK}","host":"web1"}}"#)
        );
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
        let open = r#"{"sk_live_abcd1234":1,"host":"web1"}"#;
        report.clear();
        let out = s.scrub_json_with(open.as_bytes(), &mut scratch, &mut report);
        assert!(!String::from_utf8(out.unwrap()).unwrap().contains("sk_live"));
        assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0);
    }

    /// Under observe a key is counted and left.
    #[test]
    fn an_observed_key_is_counted_and_left() {
        let s = scrubber(Redaction::Observe);
        let input = json!({"alice@example.com": 1, "n": 2});
        let (got, got_rows) = scrubbed_three_ways(&s, &input);
        assert_eq!(got, input);
        assert_eq!(got_rows, rows(&[("email", "Pii Observed 1")]));
    }

    /// A secret in a name under an observed rule is counted once and left,
    /// in a JSON key, a field's name and an XML name, the whole scrubber
    /// observing or only that rule. Azure's activity log examples name up to
    /// five nested keys `localizedValue` a record.
    #[test]
    fn an_observed_secret_in_a_name_is_counted_once() {
        fn tok(report: &crate::scrub::Report) -> Vec<(String, String)> {
            counts(report)
                .into_iter()
                .filter(|(rule, _)| rule == "tok")
                .collect()
        }
        let observing = |rule: &str, id: &str| {
            let rules = || ScrubRules::new(&RuleConfig::from_toml(rule).unwrap());
            let all = rules()
                .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
                .unwrap();
            let one = rules()
                .and_then(|rules| rules.policy().observe_rules([id]).build())
                .unwrap();
            [all, one]
        };
        let dir = "specification/monitor/resource-manager/Microsoft.Insights/Insights/\
                   ActivityLogsApi/examples/2015-04-01";
        let key = "localizedValue";
        let rule = format!("[[rules]]\nid = \"loc\"\nregex = '''{key}'''\n");
        for s in &observing(&rule, "loc") {
            for file in [
                "GetActivityLogsFiltered.json",
                "GetActivityLogsFilteredAndSelected.json",
                "GetTenantActivityLogsFiltered.json",
                "GetTenantActivityLogsFilteredAndSelected.json",
                "GetTenantActivityLogsNoParams.json",
                "GetTenantActivityLogsSelected.json",
            ] {
                let doc = crate::sub::scrub::shared_tests::corpus::file_bytes(
                    "azure-activity-examples",
                    &format!("{dir}/{file}"),
                );
                let names = |text: &str| text.matches(&format!("\"{key}\":")).count();
                assert!(names(std::str::from_utf8(&doc).unwrap()) >= 4, "{file}");
                let input: serde_json::Value = serde_json::from_slice(&doc).unwrap();
                let (out, got) = scrubbed_three_ways(s, &input);
                assert_eq!(names(&out.to_string()), names(&input.to_string()), "{file}");
                let loc: Vec<_> = got.into_iter().filter(|(rule, _)| rule == "loc").collect();
                assert_eq!(loc, rows(&[("loc", "Secret Observed 1")]), "{file}");
            }
        }
        // Hand-written: one secret in each kind of name.
        let rule = "[[rules]]\nid = \"tok\"\nregex = '''tok_[a-z]{6}'''\n";
        let want = rows(&[("tok", "Secret Observed 1")]);
        for s in &observing(rule, "tok") {
            let input = json!({"tok_abcdef": 1, "n": 2});
            assert_eq!(scrubbed_three_ways(s, &input), (input, want.clone()));
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut fields = Fields::new();
            fields.field("tok_abcdef", FieldValue::borrowed(b"1", Hint::Int));
            assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
            assert_eq!(counts(&report), want, "fields");
            for doc in ["<r><tok_abcdef>1</tok_abcdef></r>", "<r tok_abcdef=\"1\"/>"] {
                report.clear();
                let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
                assert_eq!(out, None, "{doc}");
                assert_eq!(counts(&report), want, "{doc}");
            }
        }
        // Below an object replaced whole the name goes unread and uncounted.
        let [_, s] = observing(rule, "tok");
        let input = json!({"password": {"tok_abcdef": 1}, "n": 2});
        let (out, got) = scrubbed_three_ways(&s, &input);
        assert_eq!(out, json!({"password": MASK, "n": 2}));
        assert!(got.iter().all(|(rule, _)| rule != "tok"), "{got:?}");
        // Beside a name another rule masks, in either order, the record fails
        // closed and counts nothing observed.
        let rules = format!("{rule}[[rules]]\nid = \"sec\"\nregex = '''sec_[a-z]{{6}}'''\n");
        let [_, s] = observing(&rules, "tok");
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (a, b) in [("sec_abcdef", "tok_abcdef"), ("tok_abcdef", "sec_abcdef")] {
            report.clear();
            let doc = format!(r#"{{"{a}":1,"{b}":2}}"#);
            let out = s.scrub_json_with(doc.as_bytes(), &mut scratch, &mut report);
            assert!(
                out.is_some_and(|o| !o.windows(10).any(|w| w == b"sec_abcdef")),
                "{doc}"
            );
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
            assert!(tok(&report).is_empty(), "{doc}");
            report.clear();
            let doc = format!("<r><{a}>1</{a}><{b}>2</{b}></r>");
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some(), "{doc}");
            assert!(tok(&report).is_empty(), "{doc}");
            report.clear();
            let mut fields = Fields::new();
            fields.field(a, FieldValue::borrowed(b"1", Hint::Int));
            fields.field(b, FieldValue::borrowed(b"2", Hint::Int));
            assert!(
                s.scrub_fields_with(&mut fields, &mut scratch, &mut report),
                "{a}"
            );
            assert!(tok(&report).is_empty(), "{a}");
        }
    }

    /// The mask as a name is no secret under a rule that matches it, so raw
    /// JSON and fields holding it scrub unchanged, as a `Value` does.
    #[test]
    fn the_mask_as_a_name_is_no_secret() {
        let rule = "[[rules]]\nid = \"red\"\nregex = '''REDACTED'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rule).unwrap()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let json = format!("{{\"{MASK}\":1}}");
        assert_eq!(
            s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report),
            None
        );
        let mut fields = Fields::new();
        fields.field(MASK, FieldValue::borrowed(b"1", Hint::Int));
        fields.field("j", FieldValue::borrowed(json.as_bytes(), Hint::Json));
        assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
    }

    /// A field's name is read a key at a time: a key the layers change is
    /// written as they write it, quoted as a key holding brackets is, and an
    /// RFC 5424 name, its SD-ID holding an `@`, holds no address. A key
    /// inside a JSON field is spliced into its JSON. Two names written alike
    /// fail the fields closed.
    #[test]
    fn a_field_name_is_masked_a_key_at_a_time() {
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut fields = Fields::new();
        let rows: &[(&str, &[u8], Hint)] = &[
            (r#"["alice@example.com"]"#, b"1", Hint::Int),
            ("structured_data.exampleSDID@32473.iut", b"3", Hint::Text),
            (
                "structured_data.exampleSDID@32473.eventSource",
                b"App",
                Hint::Text,
            ),
            ("j", br#"{"bob@example.org":{"n":1},"m":"x"}"#, Hint::Json),
        ];
        for (name, bytes, hint) in rows {
            fields.field(name, FieldValue::borrowed(bytes, *hint));
        }
        assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        let got: Vec<(&str, &[u8])> = super::field_pairs(&fields);
        let want: Vec<(&str, &[u8])> = vec![
            (r#"["[EMAIL_REDACTED]"]"#, b"1"),
            ("structured_data.exampleSDID@32473.iut", b"3"),
            ("structured_data.exampleSDID@32473.eventSource", b"App"),
            ("j", br#"{"[EMAIL_REDACTED]":{"n":1},"m":"x"}"#),
        ];
        assert_eq!(got, want);
        assert_eq!(report.count("email", FindKind::Redacted), 2);
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
        report.clear();
        assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        assert!(report.is_empty());

        // A value is scrubbed under its field's name as written, so an
        // exception naming it holds, and the name under it is left too.
        let excepting = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| {
                let path = r#"["alice@example.com"]"#;
                rules.policy().except_fields([path]).build()
            })
            .unwrap();
        let mut kept = Fields::new();
        let held = b"password=hunter2";
        kept.field(
            r#"["alice@example.com"]"#,
            FieldValue::borrowed(held, Hint::Text),
        );
        report.clear();
        assert!(!excepting.scrub_fields_with(&mut kept, &mut scratch, &mut report));
        let got = super::field_pairs(&kept)[0];
        assert_eq!(got, (r#"["alice@example.com"]"#, &held[..]));
        assert_eq!(report.count(FIELD_RULE, FindKind::ExceptedField), 1);

        let mut two = Fields::new();
        two.field(
            r#"["alice@example.com"]"#,
            FieldValue::borrowed(b"1", Hint::Text),
        );
        two.field(
            r#"["bob@example.org"]"#,
            FieldValue::borrowed(b"2", Hint::Text),
        );
        report.clear();
        assert!(s.scrub_fields_with(&mut two, &mut scratch, &mut report));
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 2);
        assert_eq!(report.count("email", FindKind::Redacted), 0);
        let mask = MASK.as_bytes();
        let want = [
            (r#"["[EMAIL_REDACTED]"]"#, mask),
            (r#"["[EMAIL_REDACTED]_2"]"#, mask),
        ];
        assert_eq!(super::field_pairs(&two), want);
        assert!(!s.scrub_fields_with(&mut two, &mut scratch, &mut report));
    }

    /// Two keys under one parent that would read the same renamed fail the
    /// fields closed at any depth, a value against an object too. Keys under
    /// one parent before stay one object.
    #[test]
    fn keys_alike_renamed_fail_closed_at_any_depth() {
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let alice = r#"["alice@example.com"]"#;
        let bob = r#"["bob@example.org"]"#;
        for (one, other, closed) in [
            (format!("{alice}.id"), format!("{bob}.status"), true),
            (alice.to_owned(), format!("{bob}.x"), true),
            (format!("{alice}.x"), bob.to_owned(), true),
            (format!("a{alice}.id"), format!("a{bob}.n"), true),
            (format!("{alice}.id"), format!("{alice}.status"), false),
        ] {
            let mut fields = Fields::new();
            fields.field(&one, FieldValue::borrowed(b"1", Hint::Text));
            fields.field(&other, FieldValue::borrowed(b"2", Hint::Text));
            report.clear();
            assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
            let malformed = report.count(FIELD_RULE, FindKind::Malformed);
            assert_eq!(malformed > 0, closed, "{one} {other}");
            let all = super::field_pairs(&fields);
            assert!(all.iter().all(|(n, _)| !n.contains('@')), "{one} {other}");
            let masked = all.iter().all(|&(_, v)| v == MASK.as_bytes());
            assert_eq!(masked, closed, "{one} {other}");
        }
    }

    /// Names below an object replaced whole go with it, unread, so keys there
    /// that would read the same renamed fail nothing, and the other fields
    /// keep their values.
    #[test]
    fn keys_alike_below_an_object_replaced_whole_fail_nothing() {
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut fields = Fields::new();
        let rows: &[(&str, &[u8])] = &[
            (r#"password["alice@example.com"]"#, b"1"),
            (r#"password["bob@example.org"]"#, b"2"),
            ("host", b"web1"),
        ];
        for (name, bytes) in rows {
            fields.field(name, FieldValue::borrowed(bytes, Hint::Text));
        }
        assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        let got: Vec<(&str, &[u8])> = super::field_pairs(&fields);
        assert_eq!(got, [("password", MASK.as_bytes()), ("host", &b"web1"[..])]);
        assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0);
        assert_eq!(report.count(FIELD_RULE, FindKind::Redacted), 1);
        assert_eq!(report.count("email", FindKind::Redacted), 0);
    }

    /// A name nested past the limit fails closed before any key of it is
    /// compared, its keys masked once each.
    #[test]
    fn an_over_deep_name_to_rename_fails_closed() {
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let deep = format!(r#"["alice@example.com"]{}"#, ".a".repeat(5_000));
        let mut fields = Fields::new();
        fields.field(&deep, FieldValue::borrowed(b"1", Hint::Text));
        fields.field("host", FieldValue::borrowed(b"web1", Hint::Text));
        assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
        assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0);
        let all = super::field_pairs(&fields);
        assert!(all[0].0.starts_with(r#"["[EMAIL_REDACTED]"].a.a"#));
        assert!(all.iter().all(|&(_, v)| v == MASK.as_bytes()));
    }

    /// The secret layer reads a field's name a key at a time as well as
    /// whole: a rule anchored on one key, a key written quoted, and a key
    /// holding a character its path escapes each fail the fields closed, the
    /// name the mask.
    #[test]
    fn a_secret_in_a_key_of_a_field_name_fails_closed() {
        let rules = "[[rules]]\nid = \"anchored\"\nregex = '''^sk_live_[a-z0-9]{8}$'''\n\
                     [[rules]]\nid = \"escaped\"\nregex = '''tok\"en_[a-z0-9]{8}'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rules).unwrap()).unwrap();
        let mut escaped = String::from("outer");
        crate::sub::scrub::path::push_key(&mut escaped, "tok\"en_abcd1234");
        assert!(escaped.contains('\\'), "{escaped}");
        for name in [
            "outer.sk_live_abcd1234".to_owned(),
            r#"outer["sk_live_abcd1234"]"#.to_owned(),
            escaped,
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut fields = Fields::new();
            fields.field(&name, FieldValue::borrowed(b"1", Hint::Text));
            fields.field("n", FieldValue::borrowed(b"2", Hint::Text));
            assert!(
                s.scrub_fields_with(&mut fields, &mut scratch, &mut report),
                "{name}"
            );
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{name}");
            let all = super::field_pairs(&fields);
            assert_eq!(all[0].0, MASK, "{name}");
            assert_eq!(all[1].0, "n", "{name}");
        }
    }

    /// An XML name can't hold the mask, so one the layers change fails the
    /// document closed, as a secret there does: an element's name, an
    /// attribute's and an instruction's target.
    #[test]
    fn an_xml_name_the_layers_change_fails_closed() {
        const IBAN: &str = "GB82WEST12345698765432";
        let s = scrubber(Redaction::Mask);
        assert_eq!(masked(&s, IBAN).0, "[IBAN_REDACTED]");
        for doc in [
            format!("<r><{IBAN}>1</{IBAN}></r>"),
            format!("<r {IBAN}=\"1\"/>"),
            format!("<?{IBAN} x?><r/>"),
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            assert_eq!(out.unwrap(), super::ONE_ELEMENT, "{doc}");
            assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 1, "{doc}");
        }
        // A namespace declaration's URI is no node either, so PII, a URL's
        // password or a secret in one, plain or as character references,
        // fails the document closed too, in a default or a prefixed one.
        let secrets = Scrubber::bundled().unwrap();
        // Built here so no token-like literal sits in source.
        let token = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY2zA4");
        let entity = token.replacen('g', "&#x67;", 1);
        for (s, doc, needle) in [
            (
                &s,
                "<r xmlns=\"mailto:bob@example.com\"/>".to_owned(),
                "bob",
            ),
            (
                &s,
                "<r xmlns:a=\"mailto:bob&#64;example.com\"/>".to_owned(),
                "bob",
            ),
            (&s, format!("<r xmlns:a=\"urn:{IBAN}\"/>"), IBAN),
            (
                &s,
                "<r xmlns=\"https://bob:hunter2pass@example.com/ns\"/>".to_owned(),
                "hunter2pass",
            ),
            (&secrets, format!("<r xmlns:a=\"urn:{token}\"/>"), "aB3dE5"),
            (&secrets, format!("<r xmlns=\"urn:{entity}\"/>"), "aB3dE5"),
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert!(!out.contains(needle), "{doc}: {out}");
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
        }
        // An XML name is read whole, not split at its dots as a field's
        // path is, so a card word in it anchors the card beside it.
        let card = "4111111111111111";
        for doc in [
            format!("<r><card.{card}>1</card.{card}></r>"),
            format!("<r card.{card}=\"1\"/>"),
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert!(!out.contains(card), "{doc}: {out}");
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
        }
    }

    /// The XML declaration's `xml` target names nothing, so a rule that
    /// matches it passes a declared document, and an element of that name
    /// still fails closed.
    #[test]
    fn a_rule_matching_the_xml_declaration_passes_the_document() {
        let rule = "[[rules]]\nid = \"x\"\nregex = '''\\bxml\\b'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rule).unwrap()).unwrap();
        for path in [
            "tests/documents/sample_config.xml",
            "tests/documents/test_writer.xml",
            "tests/documents/encoding/utf8.xml",
        ] {
            let doc =
                crate::sub::scrub::shared_tests::corpus::file_bytes("quick-xml-documents", path);
            assert!(doc.starts_with(b"<?xml "), "{path}");
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s.scrub_xml_with(&doc, &mut scratch, &mut report);
            let declaration = |d: &[u8]| d.split(|&b| b == b'\n').next().map(<[u8]>::to_vec);
            let kept = out.as_deref().unwrap_or(&doc);
            assert_eq!(declaration(kept), declaration(&doc), "{path}");
            assert_eq!(report.count(FIELD_RULE, FindKind::Malformed), 0, "{path}");
        }
        // Hand-written: an element named `xml` is a name the rule changes.
        let doc = "<?xml version=\"1.0\"?><r><xml>1</xml></r>";
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
        assert!(out.is_some(), "{doc}");
        assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
    }

    /// An XML name is read whole, prefix and all, so a rule over a qualified
    /// name finds it in an element or an attribute, its namespace declared or
    /// not, read directly or through a layer. The document fails closed.
    #[test]
    fn a_qualified_xml_name_is_read_whole() {
        let rule = "[[rules]]\nid = \"tok\"\nregex = '''tok:[a-z]{6}'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rule).unwrap()).unwrap();
        let mut registry = Parsers::new();
        format::register_stock(&mut registry).unwrap();
        let plan = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &registry).unwrap();
        for doc in [
            "<r><tok:abcdef>1</tok:abcdef></r>",
            r#"<r xmlns:tok="urn:t"><tok:abcdef>1</tok:abcdef></r>"#,
            r#"<r tok:abcdef="1"/>"#,
            r#"<r xmlns:tok="urn:t" tok:abcdef="1"/>"#,
        ] {
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert!(!out.contains("abcdef"), "{doc}: {out}");
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
            let line = serde_json::json!({ "doc": doc }).to_string();
            report.clear();
            let out = s.scrub_layered_with(&plan, line.as_bytes(), &mut scratch, &mut report);
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert!(!out.contains("abcdef"), "{line}: {out}");
            assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{line}");
        }
    }

    #[cfg(feature = "format-kv")]
    /// Through layers: a JSON key is masked in place in its layer, and a
    /// parser's field name, which no layer writes back, fails the record
    /// closed.
    #[test]
    fn a_layered_name_masks_in_its_layer_or_fails_closed() {
        let mut registry = Parsers::new();
        format::register_stock(&mut registry).unwrap();
        let s = scrubber(Redaction::Mask);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut run = |chain: &str, record: &str| {
            let plan = LayerPlan::from_chain(chain, &registry).unwrap();
            report.clear();
            let out = s.scrub_layered_with(&plan, record.as_bytes(), &mut scratch, &mut report);
            let out = out.map_or_else(|| record.to_owned(), |o| String::from_utf8(o).unwrap());
            let closed = report.count(FIELD_RULE, FindKind::Malformed);
            (out, closed, report.count("email", FindKind::Redacted))
        };
        assert_eq!(
            run("ndjson", r#"{"alice@example.com":1}"#),
            (r#"{"[EMAIL_REDACTED]":1}"#.to_owned(), 0, 1)
        );
        assert_eq!(
            run(
                r#"ndjson > field("doc"):ndjson"#,
                r#"{"doc":"{\"alice@example.com\":1}"}"#
            ),
            (r#"{"doc":"{\"[EMAIL_REDACTED]\":1}"}"#.to_owned(), 0, 1)
        );
        let line = "alice@example.com=1 n=2";
        let mut fields = Fields::new();
        let kv = registry.resolve("kv", None).unwrap();
        assert!(kv.parse(line.as_bytes(), &mut fields).is_ok());
        assert!(fields.iter().any(|(n, _)| n.contains("alice@example.com")));
        let (out, closed, _) = run("kv", line);
        assert!(closed > 0 && !out.contains('@'), "{out}");
    }

    /// A name is read only where its value is. Outside the scope or under an
    /// exception, a token as a JSON key, a field's key or an XML name stays
    /// and fails nothing. Inside the scope it fails the record closed, and a
    /// `Value` has the key renamed to the mask.
    #[test]
    fn a_name_is_read_where_its_value_is() {
        // Made at run time, so the source holds nothing a scanner would flag.
        let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
        let tok = format!("ghp_{run}");
        let key = tok.as_str();
        let (msg, masked) = (format!("ok {tok}"), "ok [GITHUB_PAT_REDACTED]");
        let below = format!("r.headers.{tok}");
        let excepted = [below.as_str(), &format!("r.headers.@{tok}")];
        let input = json!({"r": {"msg": msg, "headers": {key: "1"}}});
        let doc =
            format!(r#"<r><msg>{msg}</msg><headers {tok}="1"><{tok}>1</{tok}></headers></r>"#);
        let rules = ScrubRules::bundled().unwrap();
        // Scope, exceptions, and whether they read the token's names.
        let cases: [(&[&str], &[&str], bool); 4] = [
            (&["r.msg"], &[], false),
            (&[], &excepted, false),
            (&["r.headers"], &[], true),
            (&["r.headers.*"], &[], true),
        ];
        for (only, except, read) in cases {
            let name = format!("only {only:?} except {except:?}");
            let s = rules.policy().only_fields(only).except_fields(except);
            let s = s.build().unwrap();
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut fields = Fields::new();
            fields.field("r.msg", FieldValue::borrowed(msg.as_bytes(), Hint::Text));
            fields.field(&below, FieldValue::borrowed(b"1", Hint::Text));
            let json = input.to_string();
            let out = s.scrub_json_with(json.as_bytes(), &mut scratch, &mut report);
            let json_out = String::from_utf8(out.unwrap()).unwrap();
            let json_closed = report.count(FIELD_RULE, FindKind::Malformed);
            report.clear();
            assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
            let fields_closed = report.count(FIELD_RULE, FindKind::Malformed);
            report.clear();
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            let xml_out = String::from_utf8(out.unwrap()).unwrap();
            let xml_closed = report.count(FIELD_RULE, FindKind::Malformed);
            report.clear();
            let mut value = input.clone();
            assert!(s.scrub_value_with(&mut value, &mut scratch, &mut report));
            let value_closed = report.count(FIELD_RULE, FindKind::Malformed);
            if read {
                assert!(
                    json_closed > 0 && !json_out.contains(key),
                    "{name}: {json_out}"
                );
                assert!(fields_closed > 0, "{name}");
                assert!(
                    super::field_pairs(&fields)
                        .iter()
                        .all(|(n, _)| !n.contains(key))
                );
                assert!(
                    xml_closed > 0 && !xml_out.contains(key),
                    "{name}: {xml_out}"
                );
                // The message sits outside the scope, so the token there stays.
                assert_eq!(value["r"]["msg"], json!(msg), "{name}");
                let headers = value["r"]["headers"].as_object().unwrap();
                let keys: Vec<&str> = headers.keys().map(String::as_str).collect();
                assert_eq!((keys, value_closed), (vec![MASK], 1), "{name}");
                continue;
            }
            let want = json!({"r": {"msg": masked, "headers": {key: "1"}}});
            assert_eq!(
                serde_json::from_str::<Value>(&json_out).unwrap(),
                want,
                "{name}"
            );
            assert_eq!((value, value_closed), (want, 0), "{name}");
            assert_eq!(json_closed + fields_closed + xml_closed, 0, "{name}");
            let pairs = super::field_pairs(&fields);
            let want: [(&str, &[u8]); 2] = [("r.msg", masked.as_bytes()), (&below, b"1")];
            assert_eq!(pairs, want, "{name}");
            assert_eq!(xml_out, doc.replace(&msg, masked), "{name}");
        }
        // Scoped, keys alike below a value masked whole still collide with nothing.
        let scoped = ScrubRules::new(&RuleConfig::default())
            .and_then(|rules| rules.policy().only_fields(["password", "n"]).build())
            .unwrap();
        let input = json!({"password": {"alice@example.com": 1, "bob@example.org": 2}, "n": "x"});
        let (got, got_rows) = scrubbed_three_ways(&scoped, &input);
        assert_eq!(got, json!({"password": MASK, "n": "x"}));
        assert_eq!(got_rows, rows(&[(FIELD_RULE, "Field Redacted 1")]));
    }
}

/// Each plain call gives what its `_with` form gives, over the scrub corpus.
#[test]
fn the_plain_calls_scrub_as_their_with_forms() {
    use crate::sub::scrub::shared_tests::corpus::for_each_record_of;
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let tags = ["syslog", "cef", "kv", "text", "json", "ndjson", "naughty"];
    let n = for_each_record_of(&tags, |r| {
        let with = s.scrub_text_with(r.bytes, &mut scratch, &mut report);
        assert_eq!(s.scrub_text(r.bytes), with, "{}:{}", r.file, r.line);
        let with = s.scrub_json_with(r.bytes, &mut scratch, &mut report);
        assert_eq!(s.scrub_json(r.bytes), with, "{}:{}", r.file, r.line);
        #[cfg(feature = "scrub-json")]
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(r.bytes) {
            let (mut plain, mut with) = (value.clone(), value);
            let changed = s.scrub_value_with(&mut with, &mut scratch, &mut report);
            assert_eq!(s.scrub_value(&mut plain), changed, "{}:{}", r.file, r.line);
            assert_eq!(plain, with, "{}:{}", r.file, r.line);
        }
    });
    assert!(n > 100, "{n}");
}

/// `with_buffers` lends an empty report each time, and a call inside it gets
/// a pair of its own.
#[test]
fn with_buffers_lends_an_empty_report_and_a_nested_call_its_own_pair() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "api-key"
        regex = '''key=([a-z0-9]+)'''
        entropy = 1.0
        "#,
    )
    .unwrap();
    let s = Scrubber::new(&config).unwrap();
    let text = b"key=x9q2 key=z7k1";
    let redacted = |report: &Report| report.count("api-key", FindKind::Redacted);
    let outer = s.with_buffers(|scratch, report| {
        s.scrub_text_with(text, scratch, report);
        let inner = s.with_buffers(|scratch, report| {
            assert_eq!(redacted(report), 0);
            s.scrub_text_with(b"key=x9q2", scratch, report);
            redacted(report)
        });
        assert_eq!(inner, 1);
        redacted(report)
    });
    assert_eq!(outer, 2);
    assert_eq!(s.with_buffers(|_, report| redacted(report)), 0);
}

/// A buffer a call grew past the lease's limit doesn't stay in the pool,
/// when the call panics as well.
#[test]
fn a_buffer_grown_past_the_limit_leaves_the_pool() {
    use crate::sub::core::lease::{KEEP_BYTES, Scratch};
    let s = Scrubber::bundled().unwrap();
    let grow = |scratch: &mut ScrubScratch| {
        scratch.lower.reserve(1 << 20);
        scratch.spliced.reserve(1 << 20);
        scratch.names.lines.lines.reserve(1 << 20);
        scratch.names.fixed.ends.reserve(1 << 20);
        scratch.unit_names.push(&vec![b'k'; 1 << 20], false);
        scratch.number.reserve(1 << 20);
        scratch.pending.reserve(1 << 20);
        scratch.spellings.reserve(1 << 20);
        scratch.context.reserve(1 << 20);
        scratch.opened.reserve(1 << 20);
        #[cfg(feature = "scrub-json")]
        {
            scratch.value_events.reserve(1 << 20);
            scratch.value_todo.reserve(1 << 20);
        }
    };
    for panics in [false, true] {
        let call = std::panic::AssertUnwindSafe(|| {
            s.with_buffers(|scratch, _| {
                grow(scratch);
                assert!(!panics, "a caught panic");
            });
        });
        assert_eq!(std::panic::catch_unwind(call).is_err(), panics);
        let pair = s.compiled().pool.get(|| (s.scratch(), s.report()));
        let scratch = &pair.0;
        #[allow(unused_mut, reason = "two rooms are added only with scrub-json")]
        let mut rooms = vec![
            scratch.lower.room(),
            scratch.spliced.room(),
            scratch.names.lines.room(),
            scratch.names.fixed.room(),
            scratch.unit_names.room(),
            scratch.number.room(),
            scratch.pending.room(),
            scratch.spellings.room(),
            scratch.context.room(),
            scratch.opened.room(),
        ];
        #[cfg(feature = "scrub-json")]
        rooms.extend([scratch.value_events.room(), scratch.value_todo.room()]);
        assert!(
            rooms.iter().all(|&r| r <= KEEP_BYTES),
            "{panics}: {rooms:?}"
        );
    }
}

/// A record that grows the scratch's buffers past the lease's limit leaves
/// none of them over it for the next call. The name and key buffers are grown
/// by hand, as no call the bundled rules read reaches them.
#[test]
fn a_huge_record_leaves_the_next_call_a_trimmed_scratch() {
    use crate::sub::core::lease::{KEEP_BYTES, Scratch};
    let s = Scrubber::bundled().unwrap();
    let rooms = |scratch: &ScrubScratch| {
        [
            ("joined", scratch.joined.room()),
            ("keyword_hits", scratch.keyword_hits.room()),
            ("keys.words", scratch.keys.words.room()),
            ("keys.joined", scratch.keys.joined.room()),
            ("keys.levels", scratch.keys.levels.room()),
            (
                "hits",
                scratch.hits.hit_capacity() * size_of::<(u32, usize, usize)>(),
            ),
        ]
    };
    let commands = "mysql -pa ".repeat(20_000);
    let grown = s.with_buffers(|scratch, report| {
        s.scrub_text_with(commands.as_bytes(), scratch, report);
        scratch.joined.reserve(1 << 20);
        scratch.keys.words.reserve(1 << 20);
        scratch.keys.joined.reserve(1 << 20);
        scratch.keys.levels = ScopeLevels::with_room(1 << 20);
        rooms(scratch)
    });
    let small = grown.iter().filter(|&&(_, room)| room <= KEEP_BYTES);
    assert_eq!(small.count(), 0, "a buffer did not grow: {grown:?}");
    let pair = s.compiled().pool.get(|| (s.scratch(), s.report()));
    let kept = rooms(&pair.0);
    assert!(kept.iter().all(|&(_, room)| room <= KEEP_BYTES), "{kept:?}");
}

/// A `Value` scrub gives its buffers back to the scratch, so the next record
/// of the same size grows none.
#[cfg(feature = "scrub-json")]
#[test]
fn a_value_scrub_keeps_its_buffers_for_the_next_record() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut record = serde_json::json!({"msg": "hello", "items": [1, 2, {"k": "v"}]});
    s.scrub_value_with(&mut record, &mut scratch, &mut report);
    let kept = (
        scratch.value_events.capacity(),
        scratch.value_todo.capacity(),
    );
    assert!(kept.0 >= 7 && kept.1 > 0, "{kept:?}");
    s.scrub_value_with(&mut record, &mut scratch, &mut report);
    let again = (
        scratch.value_events.capacity(),
        scratch.value_todo.capacity(),
    );
    assert_eq!(kept, again);
}

/// An empty doubled-quote value masks nothing past the next pair's key, which
/// masks its own value: after a blank, glued on, bracketed, and inside a CSV
/// cell or a JSON string.
#[test]
fn a_key_after_an_empty_doubled_quote_opens_the_next_pair() {
    assert_quotes_hidden(&[
        (
            r#"password=""token=" hunter2""#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
        (
            r#"password=""token= hunter2"#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
        (
            r#"password=""token=""hunter2"""#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
        (
            r#"password: ""token: hunter2"#.to_owned(),
            &["hunter2"],
            &["token:"],
        ),
        (
            r#"password=""[token]=" hunter2""#.to_owned(),
            &["hunter2"],
            &["[token]="],
        ),
        (
            // A quoted key in brackets reads as more of the value.
            r#"password=""params['token']=" hunter2""#.to_owned(),
            &["hunter2"],
            &["password="],
        ),
        (
            r#"msg="password=""token=" hunter2""#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
        (
            r#"msg="password=""[token]=" hunter2""#.to_owned(),
            &["hunter2"],
            &["[token]="],
        ),
        (
            r#"{"m":"a=\"password=\"\"token=\" hunter2\""}"#.to_owned(),
            &["hunter2"],
            &["token="],
        ),
    ]);
}

/// A doubled-quote value with a lone close before a delimiter, and raw text
/// whose secret follows a doubled quote, mask the secret.
#[test]
fn a_doubled_quote_with_a_lone_close_masks_its_value() {
    assert_quotes_hidden(&[
        (
            r#"Server=db;Password=""hunter2";Database=app"#.to_owned(),
            &["hunter2"],
            &["Server=db;Password="],
        ),
        (
            r#"id,password=""hunter2",user="bob""#.to_owned(),
            &["hunter2"],
            &["id,password="],
        ),
    ]);
    let s = &*PAIR_SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (text, secret) in [
        (r#"name=""Password" value="hunter2""#, "hunter2"),
        (r#"password=""hun"ter2 user=bob"#, "ter2"),
    ] {
        let out = s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
        let out = String::from_utf8_lossy(out.as_deref().unwrap_or(text.as_bytes())).into_owned();
        assert!(!out.contains(secret), "{text}: {out}");
    }
}

/// A value reads to the close of the string that holds its pair, a `\"`
/// string inside a JSON string included, and a quote that may be doubled or
/// escaped never leaves the rest of the value outside the mask.
#[test]
fn a_value_stops_at_the_close_of_its_enclosing_string() {
    let kept_after = r#""other":"visible"}"#;
    assert_quotes_hidden(&[
        (
            r#""password=""hunter2""","x""#.to_owned(),
            &["hunter2"],
            &[r#""x"#],
        ),
        (
            r#"key=Password, val=Zq0b1cde"Zq00a0a0 next=1"#.to_owned(),
            &["Zq0b1cde", "Zq00a0a0"],
            &["key=Password", " next=1"],
        ),
        (r"Password='ab'' secret".to_owned(), &[" secret"], &[]),
        (r#"Password="ab"" secret"#.to_owned(), &[" secret"], &[]),
        (r#"password=""user=hunter2"""#.to_owned(), &["hunter2"], &[]),
        (
            "don't token_foo=Zq8Lm3Np7Rt2'secretTail".to_owned(),
            &["secretTail"],
            &["don't"],
        ),
        (
            "token_foo=Zq8Lm3Np7Rt2'secretTail".to_owned(),
            &["secretTail"],
            &[],
        ),
        (
            r#"{"m":"Password=Some(\"a\")","other":"visible"}"#.to_owned(),
            &["Some("],
            &[kept_after],
        ),
        (
            r#"{"m":"Password=Some(it's)","other":"visible"}"#.to_owned(),
            &["it's"],
            &[kept_after],
        ),
        (
            "password=(v1'zq )tail9 ') next=1".to_owned(),
            &["zq", "tail9"],
            &[" next=1"],
        ),
        (
            "password=Some(it's here) and 'x' next=1".to_owned(),
            &["here"],
            &[" and 'x' next=1"],
        ),
        (
            "{\"m\":\"Password: \u{201C}secret\",\"other\":\"visible\"}".to_owned(),
            &["secret"],
            &[kept_after],
        ),
        (
            "{\"m\":\"Password: \u{201C}secret\",\"other\":\"visible\u{201D}\"}".to_owned(),
            &["secret"],
            &["\"other\":\"visible\u{201D}\"}"],
        ),
        (
            r#"{"m":"msg=\"Password='secret\" other=\"visible\""}"#.to_owned(),
            &["secret"],
            &[r#"other=\"visible\""}"#],
        ),
        (
            r#"{"m":"Password=Some(a","other":"visible)"}"#.to_owned(),
            &["Some(a"],
            &[r#""other":"visible)"}"#],
        ),
        (
            r#"{"m":"key=Password, val=Zq0b1cde\"Zq00a0a0 next=1"}"#.to_owned(),
            &["Zq0b1cde", "Zq00a0a0"],
            &[" next=1"],
        ),
        (
            r#"{"m":"Password='ab'' secret","other":"visible"}"#.to_owned(),
            &[" secret"],
            &[kept_after],
        ),
        (
            r#"{"m":"Password=\"ab\"\" secret","other":"visible"}"#.to_owned(),
            &[" secret"],
            &[kept_after],
        ),
        (
            r#"{"m":"password=\"\"user=hunter2\"\""}"#.to_owned(),
            &["hunter2"],
            &[],
        ),
    ]);
}

/// A JSON list read through a layer masks as the list alone does, in a
/// field, as a body and as the first layer, and every byte outside a masked
/// value is written back as it was: the real debconf-show list, and secrets
/// a pair, a `[name, value]` list, a flag and a key name, in lists and
/// objects, with spacing a writer wouldn't give.
#[cfg(feature = "parse")]
#[test]
fn a_json_list_in_a_layer_masks_as_the_list_alone() {
    use crate::sub::scrub::parse::Parsers;
    use crate::sub::scrub::record::LayerPlan;
    use crate::sub::scrub::shared_tests::corpus;

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut registry = Parsers::new();
    crate::sub::scrub::format::register_stock(&mut registry).unwrap();
    let field = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &registry).unwrap();
    let first = LayerPlan::from_chain("ndjson", &registry).unwrap();
    let debconf = corpus::file_bytes("jc", "tests/fixtures/generic/debconf-show.json");
    // nosemgrep: generic.secrets.security.detected-generic-secret.detected-generic-secret
    let secret = "aL8ei2iereuzee7cuJ6Cahjah1ixee2ah"; // gitleaks:allow
    let docs = [
        String::from_utf8(debconf).unwrap(),
        format!(r#"[{{"name":"jwt_secret","value":"{secret}"}}]"#),
        format!(r#" [ [ {{"name" : "jwt_secret", "value" : "{secret}"}} ] ] "#),
        format!(r#"{{"env":[{{"name":"jwt_secret","value":"{secret}"}}]}}"#),
        format!(r#"{{"name":"jwt_secret","value":"{secret}"}}"#),
        format!(r#"[{{"asked":true,"name":"jwt_secret","value":"{secret}","n":1}}]"#),
        format!(r#"[{{"key":"jwt_secret","val":"{secret}"}}]"#),
        format!(r#"[{{"name":"password","value":"{secret}"}}]"#),
        format!(r#"["--password","{secret}"]"#),
        format!(r#"[{{"password":"{secret}"}}]"#),
        format!(r#"[["password","{secret}"]]"#),
    ];
    let record = |doc: &str| serde_json::json!({"id": 7, "doc": doc}).to_string();
    for doc in &docs {
        let alone = s
            .scrub_json_with(doc.as_bytes(), &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{doc}: alone, nothing masked"));
        let alone = String::from_utf8(alone).unwrap();
        assert!(!alone.contains(secret), "{doc}");

        let got = s.scrub_layered_with(&field, record(doc).as_bytes(), &mut scratch, &mut report);
        let got = String::from_utf8(got.unwrap_or_default()).unwrap();
        assert_eq!(got, record(&alone), "field {doc}");

        let got = s.scrub_layered_with(&first, doc.as_bytes(), &mut scratch, &mut report);
        let got = String::from_utf8(got.unwrap_or_default()).unwrap();
        assert_eq!(got, alone, "first layer {doc}");

        #[cfg(feature = "format-syslog")]
        {
            let body = LayerPlan::from_chain("syslog > ndjson", &registry).unwrap();
            let line = |doc: &str| format!("<34>1 2026-12-06T01:02:03Z h a p m - {doc}");
            let got = s.scrub_layered_with(&body, line(doc).as_bytes(), &mut scratch, &mut report);
            let got = String::from_utf8(got.unwrap_or_default()).unwrap();
            assert_eq!(got, line(&alone), "body {doc}");
        }
    }
}

/// A JSON list layer cut short, with text after its `]`, or behind a byte
/// order mark, fails closed: none of it comes back.
#[cfg(feature = "parse")]
#[test]
fn a_torn_json_list_layer_fails_closed() {
    use crate::sub::scrub::parse::Parsers;
    use crate::sub::scrub::record::LayerPlan;

    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let field = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &Parsers::new()).unwrap();
    for doc in [
        r#"[{"name":"jwt_secret","value":"hunter2hunter2"}"#,
        r#"[{"name":"jwt_secret","value":"hunter2hunter2"}] tail"#,
        "\u{feff}[{\"name\":\"jwt_secret\",\"value\":\"hunter2hunter2\"}]",
        "\u{feff}{\"password\":\"hunter2hunter2\"}",
    ] {
        let record = serde_json::json!({"doc": doc}).to_string();
        report.clear();
        let got = s
            .scrub_layered_with(&field, record.as_bytes(), &mut scratch, &mut report)
            .unwrap_or_else(|| panic!("{doc}: came back as it was"));
        assert!(only_json_masks(b"{", &got), "{doc}");
        assert!(report.count(FIELD_RULE, FindKind::Malformed) > 0, "{doc}");
    }
}

/// Through every layer, a coloured pair's value is masked, the colour
/// sequences around it stay, and a second pass changes nothing. The first row
/// is structlog's coloured console pair, cited in the field layer's test.
#[test]
fn a_coloured_pair_masks_its_value_and_keeps_its_colour() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (text, want) in [
        (
            "\x1b[36mpassword\x1b[0m=\x1b[35mhunter2Zx9\x1b[0m \x1b[36muser\x1b[0m=\x1b[35malice\x1b[0m",
            "\x1b[36mpassword\x1b[0m=\x1b[35m[CREDENTIAL_FIELD_REDACTED]\x1b[0m \x1b[36muser\x1b[0m=\x1b[35malice\x1b[0m",
        ),
        (
            "token=\x1b[31mghp_abcdefghijklmnopqrstuvwxyz0123456789\x1b[0m",
            "token=\x1b[31m[CREDENTIAL_FIELD_REDACTED]\x1b[0m",
        ),
        (
            "\x1b[1;31mpassword\x1b[0m: \x1b[33mhunter2Zx9\x1b[0m, user: bob",
            "\x1b[1;31mpassword\x1b[0m: \x1b[33m[CREDENTIAL_FIELD_REDACTED]\x1b[0m, user: bob",
        ),
    ] {
        let out = s
            .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map(String::from_utf8)
            .transpose()
            .unwrap();
        assert_eq!(out.as_deref(), Some(want), "{text:?}");
        let again = s.scrub_text_with(want.as_bytes(), &mut scratch, &mut report);
        assert_eq!(again, None, "{want:?}");
    }
}

/// A credential name beside a `%XX` escape, or ending in a backslash, masks, and a second scrub
/// changes nothing. A name spelled with escapes, `%70` in a URL path and a Windows path keep their
/// text. JSON's own escapes are read, so a key they spell masks.
#[test]
fn a_name_beside_an_escape_masks_and_one_spelled_with_escapes_stays() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let rows: Vec<(&str, String)> = vec![
        ("a=1 %00password=hunter2Xy9", format!("a=1 %00password={M}")),
        ("pass%3Dword=hunter2Xy9", format!("pass%3D{M}")),
        (
            r#"value="hunter2Xy9"; name="password""#,
            format!(r#"value="{M}"; name="password""#),
        ),
        // A name ending in an escaped backslash, its closing quote unescaped.
        (
            r#"{"pass\\":"S3cretValue123"}"#, // nosemgrep gitleaks:allow
            format!(r#"{{"pass\\":"{M}"}}"#),
        ),
        // A name ending in a backslash before punctuation.
        (r"password\!=S3cretValue123", format!(r"password\!={M}")), // nosemgrep gitleaks:allow
    ];
    let kept = [
        "GET /a/%70assword/b?x=1",
        "%70assword=hunter2Xy9",
        r"p\u0061ssword=hunter2Xy9",
        r"path=C:\temp\token.txt user=bob",
        r"C:\temp\secrets\new=abc",
        r#"value="bob"; name="user""#,
        r#"value="true"; name="password""#,
        "value=3; name=max_tokens",
        "pass%7word=hunter2Xy9",
        "%7assword=hunter2Xy9",
        // `\s` and `\w` escape nothing a C or Python string reads, so the name stays as written.
        r"pa\ssword=S3cretValue123",      // nosemgrep gitleaks:allow
        r"pass\word=S3cretValue123",      // nosemgrep gitleaks:allow
        r"pa\x7sword=S3cretValue123",     // nosemgrep gitleaks:allow
        r#"{"user\\":"S3cretValue123"}"#, // nosemgrep gitleaks:allow
        r"user\!=S3cretValue123",         // nosemgrep gitleaks:allow
        r"password\\=S3cretValue123",     // nosemgrep gitleaks:allow
    ];
    let mut scrub = |text: &str| {
        s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    for (text, want) in &rows {
        assert_eq!(scrub(text).as_deref(), Some(want.as_str()), "{text:?}");
        assert_eq!(scrub(want), None, "{want:?}");
    }
    for text in kept {
        assert_eq!(scrub(text), None, "{text:?}");
    }
    let json_rows: Vec<(&str, String)> = vec![
        (
            r#"{"p\u0061ssword":"hunter2Xy9"}"#,
            format!(r#"{{"p\u0061ssword":"{M}"}}"#),
        ),
        (
            r#"{"msg":"{\"sec\tret\":\"hunter2Xy9\"}"}"#,
            format!(r#"{{"msg":"{{\"sec\tret\":\"{M}\"}}"}}"#),
        ),
    ];
    let json_kept = [
        r#"{"k%61fka":{"key":"S3cretValue123"}}"#, // nosemgrep gitleaks:allow
        r#"{"%70ath":"/srv/app"}"#,
        r#"{"url":"/a/%70assword/b"}"#,
        r#"{"100%":"hunter2Xy9"}"#,
        r#"{"a\tb":"hunter2Xy9"}"#,
        r#"{"msg":"{\"a\tb\":\"hunter2Xy9\"}"}"#,
    ];
    let json = |text: &str| {
        s.scrub_json(text.as_bytes())
            .map(|b| String::from_utf8(b).unwrap())
    };
    for (text, want) in &json_rows {
        assert_eq!(json(text).as_deref(), Some(want.as_str()), "{text:?}");
        assert_eq!(scrub(text).as_deref(), Some(want.as_str()), "{text:?}");
        assert_eq!(json(want), None, "{want:?}");
    }
    for text in json_kept {
        assert_eq!(json(text), None, "{text:?}");
    }
}

/// A credential name in JSON held in a JSON string masks through the JSON and text layers
/// whatever escapes spell it, or with a `\!` or a terminal code after it. A second scrub changes
/// nothing.
#[test]
fn a_name_in_json_held_in_a_string_reads_its_doubled_escapes() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |t: &str| {
        s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    let json = |t: &str| {
        s.scrub_json(t.as_bytes())
            .map(|b| String::from_utf8(b).unwrap())
    };
    for name in [
        r"\\u0070assword",
        r"pa\\u0073sword",
        r"password\\!",
        r"password\\u001b[0m",
    ] {
        let line = format!(r#"{{"msg":"{{\"{name}\":\"S3cretValue123\"}}"}}"#);
        let want = format!(r#"{{"msg":"{{\"{name}\":\"{M}\"}}"}}"#);
        assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(json(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(text(&want), None, "{want:?}");
        assert_eq!(json(&want), None, "{want:?}");
    }
    // The mask lands after characters the outer string escapes, of 1 to 4 bytes.
    for before in r"\u0041 \u00e9 \u20ac \ud83d\ude00 \/ \\n".split(' ') {
        let line =
            |value: &str| format!(r#"{{"msg":"{{\"a\":\"{before}\",\"password\":\"{value}\"}}"}}"#);
        assert_eq!(json(&line("S3cretValue123")), Some(line(M)), "{before}");
    }
    let user = r#"{"msg":"{\"user\\u0041\":\"S3cretValue123\"}"}"#;
    assert_eq!(text(user), None);
    assert_eq!(json(user), None);
    // Outside a string, `\\u001b[1m` opens no code.
    assert_eq!(text(r"pass\\u001b[1mword=S3cretValue123"), None);
}

/// A quoted credential name holding a character no bare key holds, at its end or inside it,
/// masks as JSON reads the name, to its opening quote: through the text layer in either quote
/// and in JSON held in a string, and through the JSON layer. A second scrub changes nothing. Such
/// a name that spells no term keeps its text.
#[test]
fn a_quoted_name_reads_to_its_opening_quote() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let v = "S3cretValue123"; // nosemgrep gitleaks:allow
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |t: &str| {
        s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    let json = |t: &str| {
        s.scrub_json(t.as_bytes())
            .map(|b| String::from_utf8(b).unwrap())
    };
    for name in [
        "password!",
        r"password\\!",
        "password?",
        "password ",
        "password\u{ff01}",
        "my password!",
        "pass!word",
        r"pass\\word",
    ] {
        let json_rows = [
            (
                format!(r#"{{"{name}":"{v}"}}"#),
                format!(r#"{{"{name}":"{M}"}}"#),
            ),
            (
                format!(r#"{{"{name}":["{v}"]}}"#),
                format!(r#"{{"{name}":"{M}"}}"#),
            ),
            (
                format!(r#"{{"msg":"{{\"{name}\":\"{v}\"}}"}}"#),
                format!(r#"{{"msg":"{{\"{name}\":\"{M}\"}}"}}"#),
            ),
        ];
        for (line, want) in &json_rows {
            assert_eq!(text(line).as_deref(), Some(want.as_str()), "{line:?}");
            assert_eq!(json(line).as_deref(), Some(want.as_str()), "{line:?}");
            assert_eq!(text(want), None, "{want:?}");
            assert_eq!(json(want), None, "{want:?}");
        }
        for (line, want) in [
            (format!("'{name}'='{v}'"), format!("'{name}'='{M}'")),
            (format!(r#""{name}": {v}"#), format!(r#""{name}": {M}"#)),
        ] {
            assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
            assert_eq!(text(&want), None, "{want:?}");
        }
    }
    for line in [
        format!(r#"{{"user!":"{v}"}}"#),
        format!(r#"{{"msg":"{{\"user!\":\"{v}\"}}"}}"#),
        format!("'user name!'='{v}'"),
    ] {
        assert_eq!(text(&line), None, "{line:?}");
    }
}

/// A bare credential name ending in punctuation masks the value after its separator, a
/// comparison's `!=` included, as a credential in a comparison is still one. A second scrub
/// changes nothing. Prose before a colon, a name that spells no term, a comparison of no
/// credential, and a PAM module's `(service:auth):` keep their text.
#[test]
fn a_bare_name_ending_in_punctuation_masks_its_value() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let v = "S3cretValue123"; // nosemgrep gitleaks:allow
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |t: &str| {
        s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    for key in [
        "password#=",
        "password?: ",
        "password@: ",
        "password!=",
        "password!!=",
        "x password~=",
        r"password\\!=",
        "password != ",
    ] {
        let line = format!("{key}{v}");
        let want = format!("{key}{M}");
        assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(text(&want), None, "{want:?}");
    }
    for line in [
        format!("Did not pass: {v}"),
        format!("Forgot password? Click here: {v}"),
        format!("user!={v}"),
        "status!=200".to_owned(),
        "sshd[331]: pam_unix(sshd:auth): authentication failure; logname= uid=0".to_owned(),
        "sshd[331]: pam_unix(sshd:auth): check pass; user unknown".to_owned(),
        "vsftpd[463]: pam_listfile(vsftpd:auth): Refused user root".to_owned(),
        // A path ending in a term is no key, nor a term in a sentence ending in a mark.
        "GET /api/token/: 401".to_owned(),
        r"C:\Users\admin\secret\: denied".to_owned(),
        "Did you pass?: maybe".to_owned(),
        "Missing token!: retrying".to_owned(),
    ] {
        assert_eq!(text(&line), None, "{line:?}");
    }
    // A record reads a name past its marks too, however many it ends in.
    let record = |value: &str| format!(r#"{{"password{}":"{value}"}}"#, "_".repeat(300));
    let out = s.scrub_json(record(v).as_bytes()).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), record(M));
    // Its last 256 bytes name it, and the 256th from its end is half of an accented letter here.
    let long = "\u{e9}".repeat(200);
    let record = |name: &str, value: &str| format!(r#"{{"{name}":"{value}"}}"#);
    let (ends, starts) = (format!("{long}_password"), format!("password_{long}"));
    let out = s.scrub_json(record(&ends, v).as_bytes()).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), record(&ends, M));
    assert_eq!(s.scrub_json(record(&starts, v).as_bytes()), None);
}

/// A quoted credential name holding `:` or `=` takes the separator after its closing quote,
/// never one inside it, through the text layer in either quote and in JSON held in a string,
/// and through the JSON layer. A second scrub changes nothing. A pair inside a quoted value,
/// and a separator inside a value, read as before.
#[test]
fn a_separator_inside_a_quoted_name_is_part_of_it() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let v = "S3cretValue123"; // nosemgrep gitleaks:allow
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |t: &str| {
        s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    let json = |t: &str| {
        s.scrub_json(t.as_bytes())
            .map(|b| String::from_utf8(b).unwrap())
    };
    for (line, want) in [
        (
            format!(r#"{{"password:":"{v}"}}"#),
            format!(r#"{{"password:":"{M}"}}"#),
        ),
        (
            format!(r#"{{"my password:":"{v}"}}"#),
            format!(r#"{{"my password:":"{M}"}}"#),
        ),
        (
            format!(r#"{{"a:b":"c","password:":"{v}"}}"#),
            format!(r#"{{"a:b":"c","password:":"{M}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{{\"password:\":\"{v}\"}}"}}"#),
            format!(r#"{{"msg":"{{\"password:\":\"{M}\"}}"}}"#),
        ),
        // Blanks between the separator and the closing quote.
        (
            format!(r#"{{"password: ": "{v}"}}"#),
            format!(r#"{{"password: ": "{M}"}}"#),
        ),
    ] {
        assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(json(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(text(&want), None, "{want:?}");
        assert_eq!(json(&want), None, "{want:?}");
    }
    for (line, want) in [
        (
            format!(r#""password="="{v}""#),
            format!(r#""password="="{M}""#),
        ),
        (
            format!(r#""password:"="{v}""#),
            format!(r#""password:"="{M}""#),
        ),
        (format!("'password:'='{v}'"), format!("'password:'='{M}'")),
        (
            format!("'password: ' = '{v}'"),
            format!("'password: ' = '{M}'"),
        ),
        (
            format!(r#"{{"password=  ":"{v}"}}"#),
            format!(r#"{{"password=  ":"{M}"}}"#),
        ),
        (
            format!(r#"{{"msg":"password: {v}"}}"#),
            format!(r#"{{"msg":"password: {M}"}}"#),
        ),
        (
            format!(r#"msg="Note: password: {v}""#),
            format!(r#"msg="Note: password: {M}""#),
        ),
    ] {
        assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
        assert_eq!(text(&want), None, "{want:?}");
    }
    for line in [
        format!(r#"{{"user:":"{v}"}}"#),
        r#"{"time":"12:30","user":"bob"}"#.to_owned(),
    ] {
        assert_eq!(text(&line), None, "{line:?}");
    }
}

/// A credential name in typographic quotes reads to its opening quote as one in `"` does, in each
/// pairing languages write, with a `:` inside it taking the separator after the closing quote. A
/// second scrub changes nothing. Such a name that spells no term keeps its text.
#[test]
fn a_name_in_typographic_quotes_reads_as_a_quoted_name() {
    const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
    let v = "S3cretValue123"; // nosemgrep gitleaks:allow
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |t: &str| {
        s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report)
            .map(|b| String::from_utf8(b).unwrap())
    };
    for (open, close) in [
        ('\u{201c}', '\u{201d}'),
        ('\u{2018}', '\u{2019}'),
        ('\u{201e}', '\u{201c}'),
        ('\u{ab}', '\u{bb}'),
        ('\u{bb}', '\u{ab}'),
        ('\u{300c}', '\u{300d}'),
    ] {
        for name in [
            "password",
            "password!",
            "my password!",
            "password:",
            "password: ",
        ] {
            let line = format!("{open}{name}{close}: {v}");
            let want = format!("{open}{name}{close}: {M}");
            assert_eq!(text(&line).as_deref(), Some(want.as_str()), "{line:?}");
            assert_eq!(text(&want), None, "{want:?}");
        }
        let user = format!("{open}user!{close}: {v}");
        assert_eq!(text(&user), None, "{user:?}");
    }
}

/// Through every layer, a value a terminal code sits next to masks as it does
/// with none: the secret and PII layers read a shadow of the text with each
/// code dropped, and each code outside a value stays where it was. A second
/// pass changes nothing.
#[test]
fn a_value_beside_a_terminal_code_masks_and_the_code_stays() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let card = "[CREDIT_CARD_REDACTED]";
    let aws = "[AWS_ACCESS_TOKEN_REDACTED]";
    let email = "[EMAIL_REDACTED]";
    let field = "[CREDENTIAL_FIELD_REDACTED]";
    for (text, want) in [
        (
            "\x1b[3mcard\x1b[0m\x1b[2m=\x1b[0m4111111111111111".to_owned(),
            format!("\x1b[3mcard\x1b[0m\x1b[2m=\x1b[0m{card}"),
        ),
        (
            "x \x1b[32mBearer abcdef0123456789abcdef\x1b[0m y".to_owned(),
            format!("x \x1b[32mBearer {field}\x1b[0m y"),
        ),
        (
            "x \x1b[31mAKIAZ7Q2XW4RT6YP3MNB\x1b[0m y".to_owned(), // nosemgrep gitleaks:allow
            format!("x \x1b[31m{aws}\x1b[0m y"),
        ),
        (
            "x \x1b[31malice@example.com\x1b[0m y".to_owned(),
            format!("x \x1b[31m{email}\x1b[0m y"),
        ),
        // grep's colour, and an erase that is no colour.
        (
            "x \x1b[01;31m\x1b[KAKIAZ7Q2XW4RT6YP3MNB\x1b[m\x1b[K y".to_owned(), // nosemgrep gitleaks:allow
            format!("x \x1b[01;31m\x1b[K{aws}\x1b[m\x1b[K y"),
        ),
        (
            "x \x1b[2Kalice@example.com y".to_owned(),
            format!("x \x1b[2K{email} y"),
        ),
        // Past ASCII next to a code.
        (
            "\u{e9}\u{a0}\x1b[31malice@example.com\x1b[0m\u{a0}\u{fc}".to_owned(),
            format!("\u{e9}\u{a0}\x1b[31m{email}\x1b[0m\u{a0}\u{fc}"),
        ),
        // An ESC with no complete sequence after it is no code, and stays.
        (
            "x alice@example.com \x1b[31".to_owned(),
            format!("x {email} \x1b[31"),
        ),
        // JSON-escaped codes, as a JSON log line holds them.
        (
            r#"{"msg":"\u001b[31mAKIAZ7Q2XW4RT6YP3MNB\u001b[0m"}"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"{{"msg":"\u001b[31m{aws}\u001b[0m"}}"#),
        ),
        (
            r#"{"msg":"Bearer\u001b[0m secret123"}"#.to_owned(),
            format!(r#"{{"msg":"Bearer\u001b[0m {field}"}}"#),
        ),
        (
            r#"{"msg":"X-Upstream: \u001b[31mBasic dXNlcjpwYXNz\u001b[0m"}"#.to_owned(),
            format!(r#"{{"msg":"X-Upstream: \u001b[31mBasic {field}\u001b[0m"}}"#),
        ),
        (
            r#"{"msg":"X-Upstream: Basic\u001b[0m dXNlcjpwYXNz"}"#.to_owned(),
            format!(r#"{{"msg":"X-Upstream: Basic\u001b[0m {field}"}}"#),
        ),
    ] {
        let out = s
            .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map(String::from_utf8)
            .transpose()
            .unwrap();
        assert_eq!(out.as_deref(), Some(want.as_str()), "{text:?}");
        let again = s.scrub_text_with(want.as_bytes(), &mut scratch, &mut report);
        assert_eq!(again, None, "{want:?}");
    }
}

/// A colour code draws nothing, so every layer reads the name or value it splits
/// whole, wherever it splits it, and the mask takes the code with it. One between a
/// label and a token bounds the token, as a code that moves the cursor does. Each
/// value counts once.
#[test]
fn a_terminal_code_inside_a_value_goes_with_its_mask() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let key = "AKIAZ7Q2XW4RT6YP3MNB"; // nosemgrep gitleaks:allow
    let aws = "[AWS_ACCESS_TOKEN_REDACTED]";
    let field = "[CREDENTIAL_FIELD_REDACTED]";
    let mut rows = vec![
        (
            format!(
                "x \x1b[01;31m\x1b[K{}\x1b[m\x1b[K{} y",
                &key[..4],
                &key[4..]
            ),
            format!("x \x1b[01;31m\x1b[K{aws} y"),
        ),
        (format!("INFO\x1b[0m{key} y"), format!("INFO\x1b[0m{aws} y")),
        (
            format!("x\x1b[0m\x1b[32m{key}\x1b[0m y"),
            format!("x\x1b[0m\x1b[32m{aws}\x1b[0m y"),
        ),
        (format!("x\x1b[5C{key} y"), format!("x\x1b[5C{aws} y")),
        (
            "password=hun\x1b[01;31m\x1b[Kter2\x1b[m\x1b[KZx9 end".to_owned(),
            format!("password={field} end"),
        ),
        // A word a coloured name's end spells is no name.
        (
            "com\x1b[1mpass=north".to_owned(),
            "com\x1b[1mpass=north".to_owned(),
        ),
    ];
    // A number straight after a coloured label that ends in a digit.
    for (number, mask) in [
        #[cfg(feature = "scrub-phone")]
        ("+61 400 000 000", "PHONE"),
        ("4111 1111 1111 1111", "CREDIT_CARD"),
        ("GB82 WEST 1234 5698 7654 32", "IBAN"),
    ] {
        rows.push((
            format!("\x1b[32m7\x1b[0m{number}, x"),
            format!("\x1b[32m7\x1b[0m[{mask}_REDACTED], x"),
        ));
    }
    for (before, whole, after, mask) in [
        ("x ", key, " y", aws),
        ("card ", "4111111111111111", " y", "[CREDIT_CARD_REDACTED]"),
        ("x ", "alice@example.com", " y", "[EMAIL_REDACTED]"),
        ("postgres://svc:", "hunter2Zx9", "@db/x", field),
        ("password=", "hunter2Zx9", " y", field),
        ("x ", "password", "=hunter2Zx9", ""),
        ("x ", "api_key", ": hunter2Zx9", ""),
    ] {
        for i in 1..whole.len() {
            let split = format!("{}\x1b[1m{}", &whole[..i], &whole[i..]);
            let want = if mask.is_empty() {
                format!("{before}{split}{}", after.replace("hunter2Zx9", field))
            } else {
                format!("{before}{mask}{after}")
            };
            rows.push((format!("{before}{split}{after}"), want));
        }
    }
    // The same text in JSON, its codes escaped.
    let json = |t: &str| format!(r#"{{"msg":"x\n{}"}}"#, t.replace('\x1b', r"\u001b"));
    let held: Vec<_> = rows.iter().map(|(t, w)| (json(t), json(w))).collect();
    for (text, want) in rows.into_iter().chain(held) {
        report.clear();
        let out = s
            .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| text.clone(), |b| String::from_utf8(b).unwrap());
        assert_eq!(out, want, "{text:?}");
        let redacted = report.entries().filter(|e| e.kind == FindKind::Redacted);
        let redacted: u32 = redacted.map(|e| e.count).sum();
        assert_eq!(redacted, u32::from(want.contains("_REDACTED]")), "{text:?}");
        let again = s.scrub_text_with(want.as_bytes(), &mut scratch, &mut report);
        assert_eq!(again, None, "{want:?}");
    }
}

/// A terminal code that moves the cursor stands apart from the name or token straight after it.
#[test]
fn a_secret_straight_after_a_terminal_code_masks() {
    let s = Scrubber::bundled().unwrap();
    let key = concat!("AK", "IA", "Q4XZ7RNVKW3HJ2TB");
    let aws = "[AWS_ACCESS_TOKEN_REDACTED]";
    let field = "[CREDENTIAL_FIELD_REDACTED]";
    let mut rows = Vec::new();
    for code in [
        "x \x1b[31m",
        "x\x1b[2J",
        "x\x1b[5C",
        "x\x1b[?25h",
        "x\x1b[1 q",
    ] {
        rows.push((format!("{code}{key} y"), format!("{code}{aws} y")));
        for name in ["password=", "token=", "api_key: ", "Bearer ", "--password "] {
            rows.push((
                format!("{code}{name}hunter2Zx9q"),
                format!("{code}{name}{field}"),
            ));
        }
        rows.push((
            format!("{code}sqlcmd -S h -P hunter2Zx9q"),
            format!("{code}sqlcmd -S h -P [GRIPPO_SQLCMD_PASSWORD_FLAG_REDACTED]"),
        ));
    }
    // A colour code straight after a letter parts a program's name from it.
    rows.push((
        "INFO\x1b[31mmysql -phunter2Zx9q".to_owned(),
        "INFO\x1b[31mmysql -p[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED]".to_owned(),
    ));
    rows.push((
        "\x1b[1Pin@example.com".to_owned(),
        "\x1b[1P[EMAIL_REDACTED]".to_owned(),
    ));
    rows.push((
        "x\x1b[5C4111 1111 1111 1111 y".to_owned(),
        "x\x1b[5C[CREDIT_CARD_REDACTED] y".to_owned(),
    ));
    rows.push((
        "\x1b[31ready for bob".to_owned(),
        "\x1b[31ready for bob".to_owned(),
    ));
    let json = |t: &str| serde_json::json!({ "m": t }).to_string();
    let held: Vec<_> = rows.iter().map(|(t, w)| (json(t), json(w))).collect();
    for (text, want) in rows.into_iter().chain(held) {
        for text in [&text, &want] {
            let out = s.scrub_text(text.as_bytes());
            let out = out.map_or_else(|| text.clone(), |b| String::from_utf8(b).unwrap());
            assert_eq!(out, want, "{text:?}");
        }
    }
}

/// A JSON line scrubbed as text masks what its decoded string masks, a `\b`
/// rule's match straight after a `\n`, `\r` or `\t` escape included, and the
/// escape stays. An escaped `\` before the letter is no escape of it, and a
/// line holding no JSON keeps the `\t` of `C:\temp` as it reads.
#[test]
fn a_json_escape_before_a_value_reads_as_a_word_boundary() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut text = |text: &str| {
        s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map_or_else(|| text.to_owned(), |b| String::from_utf8(b).unwrap())
    };
    let aws = "[AWS_ACCESS_TOKEN_REDACTED]";
    for escape in ["\\r\\n", "\\n", "\\t", "\\r"] {
        let line = format!(r#"{{"msg":"x{escape}AKIAZ7Q2XW4RT6YP3MNB y"}}"#); // nosemgrep gitleaks:allow
        let decoded: serde_json::Value = serde_json::from_str(&line).unwrap();
        let msg = decoded["msg"].as_str().unwrap();
        assert!(text(msg).contains(aws), "{msg:?}");
        assert_eq!(
            text(&line),
            format!(r#"{{"msg":"x{escape}{aws} y"}}"#),
            "{line}"
        );
    }
    for line in [
        r#"{"msg":"C:\\nAKIAZ7Q2XW4RT6YP3MNB y"}"#, // nosemgrep gitleaks:allow
        r"x C:\tAKIAZ7Q2XW4RT6YP3MNB y",            // nosemgrep gitleaks:allow
    ] {
        assert_eq!(text(line), line, "{line}");
    }
    // An escaped blank before a flag and a carriage return are blanks too.
    let flag = "[GRIPPO_MYSQL_PASSWORD_FLAG_REDACTED]";
    assert_eq!(
        text(r#"{"c":"mysql\u0020-phunter2xyz"}"#),
        format!(r#"{{"c":"mysql\u0020-p{flag}"}}"#)
    );
    assert_eq!(
        text("run\r--password hunter2xyz"),
        "run\r--password [CREDENTIAL_FIELD_REDACTED]"
    );
}

/// Jackson's pretty printer writes a blank before a key's colon. What such a
/// record hides, and what is left of it, is as with none.
#[test]
fn json_with_a_blank_before_its_colon_scrubs_as_with_none() {
    let s = Scrubber::bundled().unwrap();
    let akia = ["AKIA", "Z7Q2XW4RT6YP3MNB"].concat();
    for (record, value) in [
        (r#"{"msg":"{v}","n":1}"#, r"password=\nhunter2"),
        (r#"{"msg":"{v}","n":1}"#, r"password: hunter2\r\nnext"),
        (r#"{"n":1,"msg":"{v}"}"#, r"aes128\tbob@example.com\tnone"),
        (r#"{"msg":"{v}"}"#, &format!(r"x\r{akia} y")),
        (r#"{"msg":"{v}"}"#, r#"cmd=\"mysql -u root -phunter2\" n"#),
        (r#"{"password":"{v}","n":1}"#, "hunter2"),
        (r#"{"msg":"{v}","n":1}"#, "Illegal header value b'hunter2"),
        (
            r#"{"msg":"{v}","n":1}"#,
            r"Illegal header value b'a\\' hunter2'",
        ),
        (
            r#"INFO {"log":"{\"msg\":\"{v}\",\"n\":1}"}"#,
            r"password=\\nhunter2",
        ),
    ] {
        let text = record.replace("{v}", value);
        let (want, _) = scrub(&s, &text);
        let want = want.expect("the record holds a value to hide");
        for colon in ["\" :", "\" : ", "\"\t : "] {
            let spaced = |text: &str| text.replace("\":", colon);
            let (out, _) = scrub(&s, &spaced(&text));
            assert_eq!(out, Some(spaced(&want)), "{text}");
            assert_eq!(scrub(&s, &spaced(&want)).0, None, "{want}");
        }
        assert!(!want.contains("hunter2") && !want.contains(&akia), "{want}");
        let json = &want[want.find('{').unwrap()..];
        assert!(
            serde_json::from_str::<serde_json::Value>(json).is_ok(),
            "{want}"
        );
    }
}

/// A JSON object or array opens with `{` or `[` and a string, blanks between
/// them or not, or `[` and numbers, literals or arrays of them before the
/// string, so its `\n`, `\r` and `\t` escapes read as blanks either way. One
/// outside the JSON on the line stays as written. In JSON held in a string the
/// escapes and codes its outer string doubles read as blanks too.
#[test]
fn json_spaced_after_its_bracket_reads_its_escapes_as_blanks() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let aws = "[AWS_ACCESS_TOKEN_REDACTED]";
    let stripe = "[STRIPE_ACCESS_TOKEN_REDACTED]";
    // Joined at run time: GitHub push protection refuses the literal fake key.
    let rk = ["rk", "live", "abcdefghijklmnopqrstuvwx"].join("_");
    let akia = ["AKIA", "Z7Q2XW4RT6YP3MNB"].concat();
    for (text, want) in [
        (
            r#"{ "msg": "x\nAKIAZ7Q2XW4RT6YP3MNB y" }"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"{{ "msg": "x\n{aws} y" }}"#),
        ),
        (
            r#"[ "x\tAKIAZ7Q2XW4RT6YP3MNB y" ]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[ "x\t{aws} y" ]"#),
        ),
        (
            "{\n  \"msg\": \"x\\rAKIAZ7Q2XW4RT6YP3MNB y\"\n}".to_owned(), // nosemgrep gitleaks:allow
            format!("{{\n  \"msg\": \"x\\r{aws} y\"\n}}"),
        ),
        // A member on a line of its own.
        (
            format!("[\n  \"a\",\n  \"x\\n{akia} y\"\n]"),
            format!("[\n  \"a\",\n  \"x\\n{aws} y\"\n]"),
        ),
        // One after an array that closes on a later line.
        (
            format!("[[1,\n [2]\n], \"x\\t{akia} y\"]"),
            format!("[[1,\n [2]\n], \"x\\t{aws} y\"]"),
        ),
        // A CSV cell after an array that has closed.
        (
            format!("[1,\n 2]\nx,\"C:\\{rk} y\""),
            format!("[1,\n 2]\nx,\"C:{stripe} y\""),
        ),
        // An array whose first members are numbers or literals.
        (
            r#"[1, "x\tAKIAZ7Q2XW4RT6YP3MNB y"]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[1, "x\t{aws} y"]"#),
        ),
        (
            r#"[null,-1.5e3 , true,"x\nAKIAZ7Q2XW4RT6YP3MNB y"]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[null,-1.5e3 , true,"x\n{aws} y"]"#),
        ),
        // An array whose first members are arrays, empty or of numbers.
        (
            r#"[[], "x\tAKIAZ7Q2XW4RT6YP3MNB y"]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[[], "x\t{aws} y"]"#),
        ),
        (
            r#"[[1, [2]], "x\tAKIAZ7Q2XW4RT6YP3MNB y"]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[[1, [2]], "x\t{aws} y"]"#),
        ),
        (
            r#"[1, [2], "x\nAKIAZ7Q2XW4RT6YP3MNB y"]"#.to_owned(), // nosemgrep gitleaks:allow
            format!(r#"[1, [2], "x\n{aws} y"]"#),
        ),
        // Past the JSON on a line, or before it, a `\r` stays a path's.
        (
            format!(r#"{{"a":"b"}} C:\{rk} y"#),
            format!(r#"{{"a":"b"}} C:{stripe} y"#),
        ),
        (
            format!(r#"C:\{rk} y {{"a":"b"}}"#),
            format!(r#"C:{stripe} y {{"a":"b"}}"#),
        ),
        (
            format!(r#"{{"m":"x\tAKIAZ7Q2XW4RT6YP3MNB y"}} C:\{rk} y"#), // nosemgrep gitleaks:allow
            format!(r#"{{"m":"x\t{aws} y"}} C:{stripe} y"#),
        ),
        // In JSON held in a string, an escape or code its outer string doubles.
        (
            format!(r#"{{"msg":"{{\"m\":\"x\\t{akia} y\"}}"}}"#),
            format!(r#"{{"msg":"{{\"m\":\"x\\t{aws} y\"}}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{{\"m\":\"x\\u001b[1m{akia} y\"}}"}}"#),
            format!(r#"{{"msg":"{{\"m\":\"x\\u001b[1m{aws} y\"}}"}}"#),
        ),
        // Brackets with no string after them inside the held JSON close only themselves.
        (
            format!(r#"{{"msg":"{{\"a\":[1,2],\"m\":\"x\\t{akia} y\"}}"}}"#),
            format!(r#"{{"msg":"{{\"a\":[1,2],\"m\":\"x\\t{aws} y\"}}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{{\"a\":{{}},\"m\":\"x\\t{akia} y\"}}"}}"#),
            format!(r#"{{"msg":"{{\"a\":{{}},\"m\":\"x\\t{aws} y\"}}"}}"#),
        ),
        (
            format!(r#"{{"msg":"{{\"a\":[[1],[]],\"m\":\"x\\n{akia} y\"}}"}}"#),
            format!(r#"{{"msg":"{{\"a\":[[1],[]],\"m\":\"x\\n{aws} y\"}}"}}"#),
        ),
    ] {
        let out = s
            .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
            .map(String::from_utf8)
            .transpose()
            .unwrap();
        assert_eq!(out.as_deref(), Some(want.as_str()), "{text:?}");
        let again = s.scrub_text_with(want.as_bytes(), &mut scratch, &mut report);
        assert_eq!(again, None, "{want:?}");
    }
    // A bracket with no string after it opens no JSON, so `\t` stays a path's.
    for text in [
        r"{ C:\tAKIAZ7Q2XW4RT6YP3MNB y",        // nosemgrep gitleaks:allow
        r"[ x ] C:\tAKIAZ7Q2XW4RT6YP3MNB y",    // nosemgrep gitleaks:allow
        r"[1] C:\tAKIAZ7Q2XW4RT6YP3MNB y",      // nosemgrep gitleaks:allow
        r"[1, x] C:\tAKIAZ7Q2XW4RT6YP3MNB y",   // nosemgrep gitleaks:allow
        r"[[1], x] C:\tAKIAZ7Q2XW4RT6YP3MNB y", // nosemgrep gitleaks:allow
    ] {
        assert_eq!(
            s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report),
            None,
            "{text:?}"
        );
    }
    // A `\\t` in a JSON string is a `\` and a `t`, as is a `\\\\t` in JSON held in a string.
    for text in [
        format!(r#"{{"p":"C:\\t{akia} y"}}"#),
        format!(r#"{{"msg":"{{\"p\":\"C:\\\\t{akia} y\"}}"}}"#),
    ] {
        assert_eq!(
            s.scrub_text_with(text.as_bytes(), &mut scratch, &mut report),
            None,
            "{text:?}"
        );
    }
}
