// Project:   grippo
// File:      crates/grippo/src/up_tests/decode_scrub.rs
// Purpose:   An encoded PowerShell command decoded and then scrubbed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::charset::Charset;
use crate::decode::{Codec, Decoder};
use crate::scrub::{FindKind, GITLEAKS, Report, RuleConfig, Scrubber};
use crate::shared_tests::windows_text::lab;

/// gitleaks' own true positive for its `aws-access-token` rule.
const KEY: &str = "AKIALALEMEL33243OLIB"; // nosemgrep
/// AWS's documented example key, which that rule lists as a false positive.
const EXAMPLE_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// The command line PowerShell is run with for a script, as `-EncodedCommand`
/// takes it: base64 of the script's UTF-16LE.
fn command_line(units: &[u16]) -> String {
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    format!(
        "powershell.exe -NoProfile -EncodedCommand {}",
        STANDARD.encode(bytes)
    )
}

fn encode(script: &str) -> Vec<u16> {
    script.encode_utf16().collect()
}

/// The script a command line holds, by the layers a chain names.
fn script_of(line: &str) -> Vec<u8> {
    let payload = payloads(line.as_bytes())[0];
    let mut bytes = Vec::new();
    Decoder::new(Codec::Base64 {
        url_safe: false,
        skip_whitespace: false,
    })
    .decode(payload, &mut bytes)
    .unwrap();
    let mut text = Vec::new();
    Decoder::new(Codec::Text(Charset::UTF_16LE))
        .decode(&bytes, &mut text)
        .unwrap();
    text
}

fn scrub(text: &[u8]) -> (Option<String>, Report) {
    let scrubber = Scrubber::new(&RuleConfig::from_toml(GITLEAKS).unwrap()).unwrap();
    let mut scratch = scrubber.scratch();
    let mut report = scrubber.report();
    let out = scrubber
        .scrub_text_with(text, &mut scratch, &mut report)
        .map(|b| String::from_utf8(b).unwrap());
    (out, report)
}

fn aws(report: &Report) -> u32 {
    report.count("aws-access-token", FindKind::Redacted)
}

#[test]
fn a_key_in_an_encoded_command_is_redacted_after_base64_and_utf16() {
    let script = format!("$env:AWS_ACCESS_KEY_ID = '{KEY}'; aws s3 ls");
    let line = command_line(&encode(&script));
    let (_, report) = scrub(line.as_bytes());
    assert_eq!(aws(&report), 0, "base64 hides the key from the rules");
    let utf16 = STANDARD.decode(payloads(line.as_bytes())[0]).unwrap();
    let (_, report) = scrub(&utf16);
    assert_eq!(aws(&report), 0, "UTF-16 hides it too");
    let text = script_of(&line);
    assert_eq!(text, script.as_bytes());
    let (out, report) = scrub(&text);
    let out = out.expect("the decoded script is scrubbed");
    assert_eq!(aws(&report), 1);
    assert!(!out.contains(KEY) && out.contains("aws s3 ls"), "{out}");
}

#[test]
fn a_lone_surrogate_around_a_key_doesnt_hide_it() {
    let mut units = vec![0xD800];
    units.extend(encode(&format!("Write-Output '{KEY}'")));
    units.push(0xDC00);
    let line = command_line(&units);
    let text = script_of(&line);
    let read = String::from_utf8(text.clone()).unwrap();
    assert!(
        read.starts_with('\u{FFFD}') && read.ends_with('\u{FFFD}'),
        "{read:?}"
    );
    let (out, report) = scrub(&text);
    assert_eq!(aws(&report), 1, "{out:?}");
    assert!(!out.unwrap().contains(KEY));
}

#[test]
fn a_real_encoded_command_from_a_lab_vm_scrubs_its_password() {
    for (image, bytes) in lab("encoded_command.txt") {
        let line = String::from_utf8(bytes).unwrap();
        let text = script_of(line.trim());
        let script = String::from_utf8(text.clone()).unwrap();
        assert!(script.contains(EXAMPLE_KEY), "{image}: {script}");
        let (out, report) = scrub(&text);
        let out = out.unwrap_or_else(|| panic!("{image}: nothing redacted in {script}"));
        assert!(!out.contains("Hunter2Example!"), "{image}: {out}");
        assert_eq!(aws(&report), 0, "{image}: a documented example key stays");
        assert!(out.contains(EXAMPLE_KEY), "{image}: {out}");
    }
}

/// Each `-EncodedCommand` payload in `line`: the base64 text after the flag.
fn payloads(line: &[u8]) -> Vec<&[u8]> {
    const FLAG: &[u8] = b"-EncodedCommand ";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = memchr::memmem::find(&line[from..], FLAG) {
        let start = from + at + FLAG.len();
        let len = line[start..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            .count();
        found.push(&line[start..start + len]);
        from = start + len;
    }
    found
}
