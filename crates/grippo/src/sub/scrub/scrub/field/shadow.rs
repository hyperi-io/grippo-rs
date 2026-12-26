// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/field/shadow.rs
// Purpose:   The copy of a text every layer reads, less its terminal codes and JSON escapes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A shadow holds a text as it reads on a terminal and once its JSON is decoded,
//! with the place of each difference, so what a mask leaves goes back as written.

use std::ops::Range;
use std::sync::LazyLock;

use aho_corasick::packed;

use super::Open;
use crate::sub::core::escape::backslash_run;
use crate::sub::core::hex::pair;
use crate::sub::core::terminal::sequence_len;
use crate::sub::scrub::scrub::classes::{class_ranges, range_of};

/// The combining marks.
static MARKS: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| class_ranges(r"\p{M}"));

/// Whether `c` is a combining mark.
pub(in crate::sub::scrub::scrub) fn is_mark(c: char) -> bool {
    !c.is_ascii() && range_of(&MARKS, c).is_some()
}

/// The length of the opening of a terminal code at the start of `bytes`:
/// `ESC [`, or that ESC as a JSON escape, `\u001b[` or `\u001B[`. 0 for none.
const fn code_open(bytes: &[u8]) -> usize {
    match bytes {
        [0x1b, b'[', ..] => 2,
        [b'\\', b'u', b'0', b'0', b'1', b'b' | b'B', b'[', ..] => 7,
        _ => 0,
    }
}

/// The length of the terminal code at the start of `bytes`, or 0: a complete
/// control sequence, which draws no text, as a colour `ESC [ 31 m` or an
/// erase `ESC [ K` is, its ESC raw or JSON-escaped.
pub(in crate::sub::scrub::scrub) fn code_len(bytes: &[u8]) -> usize {
    let open = code_open(bytes);
    match sequence_len(&bytes[open..]) {
        len if open > 0 && len > 0 => open + len,
        _ => 0,
    }
}

/// What a shadow blanks in `bytes`, in order: each terminal code, as
/// [`code_len`] reads one, and inside JSON each `\n`, `\r` or `\t` escape,
/// whose letter would sit against the word after it, each letter or digit
/// written `\u00XX`, and a `\u0020` before a flag's dash. In a `\"` string inside
/// another, a code or escape the outer string doubles, as `\\t`, counts too.
/// A plain-text `C:\temp` keeps its `\t`, beside JSON on its line or not, so
/// no word after a `\` loses its first letter.
fn blanks(bytes: &[u8], open: &mut Open) -> impl Iterator<Item = Range<usize>> {
    let mut hits = memchr::memchr2_iter(0x1b, b'\\', bytes);
    let mut at = 0;
    open.restart();
    std::iter::from_fn(move || {
        // One search over the text, so a path full of `\` costs no restart at each.
        for i in hits.by_ref() {
            if i < at {
                continue;
            }
            if bytes[i] == 0x1b {
                let len = code_len(&bytes[i..]);
                at = i + len.max(1);
                if len > 0 {
                    return Some(i..i + len);
                }
                continue;
            }
            let run = leading_run(&bytes[i..]);
            let last = i + run - 1;
            at = i + run;
            let odd = !run.is_multiple_of(2);
            let byte = spelled(&bytes[last..]);
            if odd && matches!(byte, Some(b'"' | b'\'')) {
                at += 5;
                return Some(last..at);
            }
            let code = code_len(&bytes[last..]);
            let len = match bytes.get(at) {
                _ if code > 0 => code,
                Some(b'n' | b'r' | b't') => 2,
                _ if byte.is_some_and(|b| b.is_ascii_alphanumeric()) => 6,
                _ if byte == Some(b' ') && bytes.get(at + 5) == Some(&b'-') => 6,
                _ => continue,
            };
            // Of a run of `\`, the last escapes what follows when the run is odd,
            // and in a string inside another when the outer string doubles an escape.
            let doubled = !odd && super::escaped_when_decoded(run) && open.at(bytes, i).json[1];
            // Before a flag's dash it's a blank in any string. One dash may be a value's.
            let after = &bytes[at + 1..];
            let dash = after.strip_prefix(b" ").unwrap_or(after);
            let valued = || {
                let mut words = bytes[i.saturating_sub(256)..i].rsplit(|b| b" \t\"".contains(b));
                words
                    .next()
                    .is_some_and(|word| word.contains(&b'=') || word.contains(&b':'))
            };
            let flag = len == 2 && dash.starts_with(b"-") && (dash.starts_with(b"--") || !valued());
            let blank = |now: super::Enclosed| now.json[0] || flag && now.quoted();
            if doubled || odd && (code > 0 || blank(open.at(bytes, i))) {
                at = last + len;
                // A doubled escape goes with both its `\`, so none is left against the word after it.
                return Some(last - usize::from(doubled)..at);
            }
        }
        None
    })
}

/// The byte JSON writes as the `\u00XX` at the start of `bytes`.
fn spelled(bytes: &[u8]) -> Option<u8> {
    pair(bytes.strip_prefix(br"\u00")?)
}

/// `value`, up to the five backslashes [`blanked`] writes for the `\u0022` or `\u0027` it ends in.
pub(in crate::sub::scrub::scrub) fn before_quote(text: &[u8], value: Range<usize>) -> Range<usize> {
    let quote = value.end + leading_run(&text[value.end..]);
    // A value read as nothing ends short of its start.
    let run = text.get(value.start..quote).map_or(0, backslash_run);
    let written = run >= 5 && run % 2 == 1 && matches!(text.get(quote), Some(b'"' | b'\''));
    value.start..value.end.min(if written { quote - 5 } else { quote })
}

/// How many backslashes open `bytes`.
fn leading_run(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|&&b| b == b'\\').count()
}

/// The pairs every blank [`blanks`] reads opens with: an ESC and its `[`, and a
/// `\` and the `u` of a JSON-escaped ESC or the letter of a `\n`, `\r` or `\t`.
/// `None` on a target with no Teddy.
static MAY_BLANK: LazyLock<Option<packed::Searcher>> = LazyLock::new(|| {
    packed::Config::new()
        .builder()
        .extend([&b"\x1b["[..], b"\\u", b"\\n", b"\\r", b"\\t"])
        .build()
});

/// Whether [`blanked`] may find something in a text that is `bytes` from its
/// first ESC or `\` on. One vector search for the pairs a blank opens with
/// settles most texts, a Windows path's `\` and a JSON string's `\"` among them.
pub(in crate::sub::scrub::scrub) fn may_shadow(bytes: &[u8]) -> bool {
    let pairs = MAY_BLANK.as_ref();
    pairs.is_none_or(|pairs| pairs.find(bytes).is_some())
}

/// Where a shadow differs, in order: each place in the latest text, empty for a
/// dropped code, and the bytes of the text read that go back there.
type Codes = Vec<(Range<usize>, Range<usize>)>;

/// `text` as every layer reads it, and where it differs. A colour or erase code
/// draws nothing, so it's dropped, and what it splits reads whole. One between a
/// word and what `starts` says is a token's start becomes blanks, as any other code
/// does, which moves the cursor, and each `\n`, `\r` or `\t` escape in JSON. A letter, digit or blank written `\u00XX` becomes itself, and a `\u0022` or
/// `\u0027` its quote behind five backslashes, which reads as `\"` does. `None`
/// when `text` holds none of them. `open` is left on the text the layers read.
pub(in crate::sub::scrub::scrub) fn blanked(
    text: &[u8],
    open: &mut Open,
    mut starts: impl FnMut(&[u8]) -> bool,
) -> Option<(Vec<u8>, Codes)> {
    let (mut shadow, mut codes, mut copied) = (Vec::new(), Codes::new(), 0);
    for from in blanks(text, open) {
        if codes.is_empty() {
            shadow.reserve(text.len());
        }
        shadow.extend_from_slice(&text[copied..from.start]);
        copied = from.end;
        let (at, written) = (shadow.len(), &text[from.clone()]);
        match written.last_chunk::<6>().and_then(|last| spelled(last)) {
            Some(b @ (b'"' | b'\'')) => shadow.extend([b'\\', b'\\', b'\\', b'\\', b'\\', b]),
            Some(byte) => shadow.push(byte),
            None if written.contains(&b'[')
                && matches!(written.last(), Some(b'm' | b'K'))
                && !(shadow.last().is_some_and(u8::is_ascii_alphanumeric)
                    && starts(&text[copied..])) => {}
            None => shadow.resize(at + written.len(), b' '),
        }
        codes.push((at..shadow.len(), from));
    }
    if codes.is_empty() {
        return None;
    }
    open.restart();
    shadow.extend_from_slice(&text[copied..]);
    Some((shadow, codes))
}

/// `out`, with the bytes of `text` each of `codes` stands for back in their place.
pub(in crate::sub::scrub::scrub) fn restore(out: &[u8], text: &[u8], codes: &Codes) -> Vec<u8> {
    let (mut whole, mut copied) = (Vec::with_capacity(out.len() + text.len()), 0);
    for (at, from) in codes {
        whole.extend_from_slice(&out[copied..at.start]);
        whole.extend_from_slice(&text[from.clone()]);
        copied = at.end;
    }
    whole.extend_from_slice(&out[copied..]);
    whole
}
