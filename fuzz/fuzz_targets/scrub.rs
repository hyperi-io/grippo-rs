// Project:   grippo
// File:      fuzz/fuzz_targets/scrub.rs
// Purpose:   Fuzz the scrubber over text, raw JSON and XML around a planted credential
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks how the rest is read: as text with a credential pair
//! spliced in where the second byte says, or as the note beside a credential
//! field in a JSON or an XML record. A scrub must not panic, must never give
//! the credential back, and a scrubbed line scrubbed again must not change.
//! The rest is also scrubbed whole as JSON and as XML, which must not panic.
//! Run it with `cargo +nightly fuzz run scrub`.

#![no_main]

use std::sync::LazyLock;

use grippo::scrub::Scrubber;
use libfuzzer_sys::fuzz_target;

/// The bundled rules and every layer, built once.
static SCRUBBER: LazyLock<Scrubber> =
    LazyLock::new(|| Scrubber::gitleaks().expect("the bundled rules build"));

const SECRET: &[u8] = b"hunter2Zx9q";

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
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let _ = s.scrub_json_with(rest, &mut scratch, &mut report);
    let _ = s.scrub_xml_with(rest, &mut scratch, &mut report);
    match pick % 3 {
        0 => {
            let at = rest
                .first()
                .map_or(0, |&b| usize::from(b) % (rest.len() + 1));
            let mut line = rest.to_vec();
            let pair = [&b" password="[..], SECRET, b" "].concat();
            line.splice(at..at, pair);
            let out = s
                .scrub_text_with(&line, &mut scratch, &mut report)
                .unwrap_or_else(|| line.clone());
            assert!(!holds(&out, SECRET), "{:?}", String::from_utf8_lossy(&out));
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
            let secret = String::from_utf8_lossy(SECRET);
            let record = format!(
                r#"{{"password":"{secret}","note":"{}"}}"#,
                json_string(rest)
            );
            let out = s.scrub_json_with(record.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some_and(|o| !holds(&o, SECRET)), "{record}");
        }
        _ => {
            let secret = String::from_utf8_lossy(SECRET);
            let record = format!(
                "<r><password>{secret}</password><note>{}</note></r>",
                xml_text(rest)
            );
            let out = s.scrub_xml_with(record.as_bytes(), &mut scratch, &mut report);
            assert!(out.is_some_and(|o| !holds(&o, SECRET)), "{record}");
        }
    }
});
