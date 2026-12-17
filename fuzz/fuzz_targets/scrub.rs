// Project:   grippo
// File:      fuzz/fuzz_targets/scrub.rs
// Purpose:   Fuzz the scrubber over text, raw JSON and XML around a planted credential
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks how the rest is read: as text with a credential
//! spliced in where the third byte says, or as the note beside a credential
//! field in a JSON or an XML record. The second byte picks the credential: a
//! key spelling, separator and quoting from [`plants`], or a token that needs
//! no key. A scrub must not panic, must never give the credential back, and a
//! scrubbed line scrubbed again must not change. The rest is also scrubbed
//! whole as JSON and as XML, which must not panic. Run it with
//! `cargo +nightly fuzz run scrub`.

#![no_main]

use std::sync::LazyLock;

use grippo::scrub::Scrubber;
use libfuzzer_sys::fuzz_target;

/// The bundled rules and every layer, built once.
static SCRUBBER: LazyLock<Scrubber> =
    LazyLock::new(|| Scrubber::bundled().expect("the bundled rules build"));

const SECRET: &str = "hunter2Zx9q";

/// Credential keys spelled as the docs list them, each a field name in JSON and XML.
const KEYS: [&str; 7] = [
    "password",
    "passwd",
    "db_password",
    "PGPASSWORD",
    "secretAccessKey",
    "x-api-key",
    "client_secret",
];

/// Separators between a key and its value in text.
const SEPARATORS: [&str; 6] = ["=", ": ", ":=", " => ", "\u{ff1d}", "\u{ff1a}"];

/// Quotes around a value in text.
const QUOTES: [&str; 3] = ["", "\"", "'"];

/// Secrets the bundled rules find with no key: a GitHub token and an AWS key
/// ID, split so secret scanners don't flag the source.
const TOKENS: [&str; 2] = [
    concat!("gh", "p_", "Zq8RkV3mW1xT7bN2cY9pL4sD6fH0jA5eG8uK"),
    concat!("AK", "IA", "Q4XZ7RNVKW3HJ2TB"),
];

/// One credential to plant: the field name a record holds it under, the text
/// spliced into a line, and the secret that must not come back.
struct Plant {
    key: &'static str,
    text: String,
    secret: &'static str,
}

/// Every key, separator and quoting, then each token.
fn plants() -> Vec<Plant> {
    let mut out = Vec::new();
    for key in KEYS {
        for sep in SEPARATORS {
            for q in QUOTES {
                let text = format!(" {key}{sep}{q}{SECRET}{q} ");
                out.push(Plant {
                    key,
                    text,
                    secret: SECRET,
                });
            }
        }
    }
    for token in TOKENS {
        let text = format!(" {token} ");
        out.push(Plant {
            key: "value",
            text,
            secret: token,
        });
    }
    out
}

static PLANTS: LazyLock<Vec<Plant>> = LazyLock::new(plants);

/// Whether `haystack` holds `needle` anywhere.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// `bytes` as the inside of a JSON string.
fn json_string(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes).chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// `bytes` as XML character data.
fn xml_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|&c| c == '\t' || c == '\n' || c >= ' ')
        .map(|c| match c {
            '<' => "&lt;".to_owned(),
            '&' => "&amp;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let [pick, plant, rest @ ..] = data else {
        return;
    };
    let plant = &PLANTS[usize::from(*plant) % PLANTS.len()];
    let secret = plant.secret.as_bytes();
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let _ = s.scrub_json_with(rest, &mut scratch, &mut report);
    let _ = s.scrub_xml_with(rest, &mut scratch, &mut report);
    // A bare secret outside its credential field is no finding, so it may survive.
    if holds(rest, secret) {
        return;
    }
    match pick % 3 {
        0 => {
            let at = rest
                .first()
                .map_or(0, |&b| usize::from(b) % (rest.len() + 1));
            let mut line = rest.to_vec();
            line.splice(at..at, plant.text.bytes());
            let out = s
                .scrub_text_with(&line, &mut scratch, &mut report)
                .unwrap_or_else(|| line.clone());
            assert!(!holds(&out, secret), "{:?}", String::from_utf8_lossy(&out));
            let again = s.scrub_text_with(&out, &mut scratch, &mut report);
            if let Some(again) = again {
                panic!(
                    "{:?} scrubbed again to {:?}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&again)
                );
            }
        }
        1 => {
            let record = format!(
                r#"{{"{}":"{}","note":"{}"}}"#,
                plant.key,
                plant.secret,
                json_string(rest)
            );
            let out = s.scrub_json_with(record.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some_and(|o| !holds(&o, secret)), "{record}");
        }
        _ => {
            let record = format!(
                "<r><{key}>{}</{key}><note>{}</note></r>",
                plant.secret,
                xml_text(rest),
                key = plant.key
            );
            let out = s.scrub_xml_with(record.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some_and(|o| !holds(&o, secret)), "{record}");
        }
    }
});
