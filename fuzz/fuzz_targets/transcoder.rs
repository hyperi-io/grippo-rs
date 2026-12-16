// Project:   grippo
// File:      fuzz/fuzz_targets/transcoder.rs
// Purpose:   Fuzz the charset transcoder, whole and in chunks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks a charset and how malformed input is handled, the
//! second a chunk size, and the rest is the input. A push must not panic, and
//! the input in chunks decodes to what it decodes to whole. Run
//! `cargo +nightly fuzz run transcoder`.

#![no_main]

use grippo::charset::{Charset, OnMalformed, Transcoder};
use libfuzzer_sys::fuzz_target;

/// The charsets the first byte picks from. `None` sniffs a byte order mark.
const LABELS: [Option<&str>; 8] = [
    None,
    Some("utf-8"),
    Some("utf-16le"),
    Some("utf-16be"),
    Some("windows-1252"),
    Some("shift_jis"),
    Some("gb18030"),
    Some("iso-8859-2"),
];

fn transcoder(label: Option<&str>, malformed: OnMalformed) -> Transcoder {
    match label.and_then(Charset::for_label) {
        Some(charset) => Transcoder::new(charset, malformed),
        None => Transcoder::sniffing(malformed),
    }
}

fuzz_target!(|data: &[u8]| {
    let [pick, size, input @ ..] = data else {
        return;
    };
    let label = LABELS[usize::from(*pick) % LABELS.len()];
    let malformed = if pick & 0x80 == 0 {
        OnMalformed::Replace
    } else {
        OnMalformed::Reject
    };
    let mut whole = Vec::new();
    let whole_ok = transcoder(label, malformed)
        .push(input, true, &mut whole)
        .is_ok();
    let mut cut = transcoder(label, malformed);
    let mut chunked = Vec::new();
    let mut chunked_ok = true;
    let mut chunks = input.chunks(usize::from(*size).max(1)).peekable();
    while let Some(chunk) = chunks.next() {
        if cut
            .push(chunk, chunks.peek().is_none(), &mut chunked)
            .is_err()
        {
            chunked_ok = false;
            break;
        }
    }
    if input.is_empty() {
        chunked_ok = cut.push(&[], true, &mut chunked).is_ok();
    }
    assert_eq!(
        whole_ok, chunked_ok,
        "{label:?} whole and chunked disagree on {input:?}"
    );
    if whole_ok {
        assert_eq!(
            whole, chunked,
            "{label:?} decoded {input:?} differently in chunks"
        );
    }
});
