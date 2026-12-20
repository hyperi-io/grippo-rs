// Project:   grippo
// File:      crates/grippo/src/sub/core/terminal.rs
// Purpose:   Terminal control sequences in a record, which draw no text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A terminal control sequence is `ESC [`, parameter bytes, intermediate bytes
//! and a final byte: a colour `ESC [ 31 m`, an erase `ESC [ K`. It draws no
//! text, so a line that was coloured or highlighted on its way here reads as
//! the line without them.

#[cfg(any(feature = "format-leef", feature = "format-cef"))]
use memchr::memchr_iter;
#[cfg(feature = "format-syslog")]
use memchr::memrchr;

/// The byte that opens a control sequence.
pub(crate) const ESC: u8 = 0x1b;

/// Whether `b` is a parameter byte of a control sequence, which come before
/// its intermediate bytes. `:` and `=` are left out, so a separator is never
/// read into a code.
pub(crate) const fn is_param(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b';' | b'<' | b'>' | b'?')
}

/// Whether `b` is an intermediate byte, which come before the final byte.
pub(crate) const fn is_intermediate(b: u8) -> bool {
    matches!(b, 0x20..=0x2f)
}

/// Whether `b` ends a control sequence. `\`, which no terminal uses, is left
/// out, so an escape in the text never reads as the end of a code.
pub(crate) const fn is_final(b: u8) -> bool {
    matches!(b, 0x40..=0x5b | 0x5d..=0x7e)
}

/// The length of the control sequence at the start of `bytes`, or 0 when none
/// starts there. An unfinished one, `ESC [ 3` with no final byte, is 0.
#[inline]
pub(crate) fn code_len(bytes: &[u8]) -> usize {
    let [ESC, b'[', rest @ ..] = bytes else {
        return 0;
    };
    match sequence_len(rest) {
        0 => 0,
        len => 2 + len,
    }
}

/// The length of the parameter, intermediate and final bytes at the start of
/// `bytes`, the rest of a control sequence after its `ESC [`, or 0 when no
/// final byte ends them.
#[inline]
pub(crate) fn sequence_len(bytes: &[u8]) -> usize {
    let params = bytes.iter().take_while(|&&b| is_param(b)).count();
    let tail = &bytes[params..];
    let inter = tail.iter().take_while(|&&b| is_intermediate(b)).count();
    match tail.get(inter) {
        Some(&b) if is_final(b) => params + inter + 1,
        _ => 0,
    }
}

/// `bytes` less the run of control sequences it opens with.
#[inline]
pub(crate) fn after_codes(mut bytes: &[u8]) -> &[u8] {
    loop {
        match code_len(bytes) {
            0 => return bytes,
            n => bytes = &bytes[n..],
        }
    }
}

/// `bytes` with every control sequence taken out, or `None` when it holds none.
#[cfg(any(feature = "format-leef", feature = "format-cef"))]
pub(crate) fn stripped(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0;
    for at in memchr_iter(ESC, bytes) {
        let len = code_len(&bytes[at..]);
        if len == 0 {
            continue;
        }
        let out = out.get_or_insert_with(|| Vec::with_capacity(bytes.len()));
        out.extend_from_slice(&bytes[copied..at]);
        copied = at + len;
    }
    out.map(|mut out| {
        out.extend_from_slice(&bytes[copied..]);
        out
    })
}

/// Where byte `at` of the bytes [`stripped`] gives for `bytes` sits in `bytes`,
/// past any codes in front of it.
#[cfg(any(feature = "format-leef", feature = "format-cef"))]
pub(crate) fn unstripped_offset(bytes: &[u8], at: usize) -> usize {
    let (mut from, mut kept) = (0, 0);
    loop {
        match code_len(&bytes[from..]) {
            0 if kept == at || from >= bytes.len() => return from,
            0 => {
                from += 1;
                kept += 1;
            }
            n => from += n,
        }
    }
}

/// `bytes` less the control sequences it ends with, and the line ends and NULs
/// around them. `bytes` itself when it ends with no control sequence.
#[cfg(feature = "format-syslog")]
pub(crate) fn trim_end_codes(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    let mut removed = false;
    loop {
        while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r' | 0) {
            end -= 1;
        }
        let Some(at) = memrchr(ESC, &bytes[..end]) else {
            break;
        };
        if code_len(&bytes[at..end]) != end - at {
            break;
        }
        end = at;
        removed = true;
    }
    if removed { &bytes[..end] } else { bytes }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_control_sequence_is_one_only_when_it_ends() {
        let cases: &[(&[u8], usize)] = &[
            (b"\x1b[0m", 4),
            (b"\x1b[m", 3),
            (b"\x1b[01;31m\x1b[K", 8),
            (b"\x1b[K", 3),
            (b"\x1b[2K text", 4),
            (b"\x1b[?25l", 6),
            (b"\x1b[1 q", 5),
            (b"\x1b[31", 0),
            (b"\x1b[", 0),
            (b"\x1b", 0),
            (b"\x1b[3:1m", 0),
            (b"\x1b[31\\", 0),
            (b"\x1b]0;title\x07", 0),
            (b"[31m", 0),
            (b"", 0),
        ];
        for &(bytes, want) in cases {
            let at = String::from_utf8_lossy(bytes);
            assert_eq!(code_len(bytes), want, "{at:?}");
        }
    }

    #[test]
    fn leading_codes_are_skipped_and_nothing_else() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"\x1b[32m\x1b[Kwords\x1b[0m", b"words\x1b[0m"),
            (b"words", b"words"),
            (b"\x1b[32", b"\x1b[32"),
            (b"\x1b[0m", b""),
            (b"", b""),
        ];
        for &(bytes, want) in cases {
            let at = String::from_utf8_lossy(bytes);
            assert_eq!(after_codes(bytes), want, "{at:?}");
        }
    }

    #[cfg(any(feature = "format-leef", feature = "format-cef"))]
    #[test]
    fn stripping_takes_each_complete_code_and_maps_offsets_back() {
        let cases: &[(&[u8], Option<&[u8]>)] = &[
            (b"a\x1b[1mb\x1b[0m|c\x1b[K", Some(b"ab|c")),
            (b"\x1b[1m\x1b[2m", Some(b"")),
            (b"x\x1b[31 y z", Some(b"x z")),
            (b"x\x1b[31", None),
            (b"x\x1b y", None),
            (b"plain", None),
            (b"", None),
        ];
        for &(bytes, want) in cases {
            let got = stripped(bytes);
            let at = String::from_utf8_lossy(bytes);
            assert_eq!(got.as_deref(), want, "{at:?}");
            let Some(clean) = got else { continue };
            for (kept, &byte) in clean.iter().enumerate() {
                let from = unstripped_offset(bytes, kept);
                assert_eq!(bytes[from], byte, "{at:?} at {kept}");
            }
            assert_eq!(unstripped_offset(bytes, clean.len()), bytes.len());
        }
    }

    #[cfg(feature = "format-syslog")]
    #[test]
    fn trailing_codes_are_trimmed_with_the_line_ends_between_them() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"text\x1b[0m", b"text"),
            (b"text\x1b[m\x1b[K\n", b"text"),
            (b"text\n\x1b[0m\r\n", b"text"),
            (b"text\x1b[0m more", b"text\x1b[0m more"),
            (b"text\x1b[0", b"text\x1b[0"),
            (b"text\n", b"text\n"),
            (b"text", b"text"),
            (b"\x1b[0m", b""),
            (b"", b""),
        ];
        for &(bytes, want) in cases {
            let at = String::from_utf8_lossy(bytes);
            assert_eq!(trim_end_codes(bytes), want, "{at:?}");
        }
    }
}
