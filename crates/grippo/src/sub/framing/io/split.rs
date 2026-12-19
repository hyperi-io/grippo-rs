// Project:   grippo
// File:      crates/grippo/src/sub/framing/io/split.rs
// Purpose:   The whole LF, NUL and octet-counted records at the front of a buffer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The whole records at the front of a buffer, for the splits whose records
//! end at a byte or a count. Each gives `each` the records it ends and stops at
//! the first frame it can't end: over the cap, cut short or not a record. It
//! keeps no state, so the step machine reads that frame from where it stopped.

use memchr::memchr;
#[cfg(target_arch = "x86_64")]
use wide::u8x32;

use crate::sub::json::json::eq_mask;

/// Where a run stopped: the bytes of the records it ended, blank lines and
/// delimiters included, and how many bytes after them it searched for an end
/// and found none.
pub(crate) type Stop = (usize, usize);

/// A long line's length, and the bytes one `any_equal` test reads.
#[cfg(target_arch = "x86_64")]
const LONG: usize = 256;

/// Consecutive short lines after which `skipped` hands the rest to `masked_apart`.
#[cfg(target_arch = "x86_64")]
const SHORT_RUN: u32 = 4;

/// The records between `delimiter`s at the front of `buf`, each with its `\r`s
/// before the delimiter dropped when `strip`, an empty one skipped. A line over
/// `max`, before its `\r`s are dropped, stops the run at its start.
///
/// A buffer whose first line is long, its first 256 bytes holding no delimiter,
/// is read by `skipped`, and any other by [`masked`].
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn delimited<'b>(
    buf: &'b [u8],
    delimiter: u8,
    strip: bool,
    max: usize,
    each: impl FnMut(&'b [u8]),
) -> Stop {
    if buf
        .first_chunk::<LONG>()
        .is_some_and(|head| !any_equal(head, u8x32::splat(delimiter)))
    {
        return skipped(buf, delimiter, strip, max, each);
    }
    masked(buf, delimiter, strip, max, each)
}

/// The records between `delimiter`s at the front of `buf`, each with its `\r`s
/// before the delimiter dropped when `strip`, an empty one skipped. A line over
/// `max`, before its `\r`s are dropped, stops the run at its start.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub(crate) fn delimited<'b>(
    buf: &'b [u8],
    delimiter: u8,
    strip: bool,
    max: usize,
    mut each: impl FnMut(&'b [u8]),
) -> Stop {
    let mut start = 0;
    // One line from `start` to `end`, `false` when it is over the cap.
    let mut line = |start: &mut usize, end: usize| {
        let line = &buf[*start..end];
        if line.len() > max {
            return false;
        }
        *start = end + 1;
        let line = match line {
            [line @ .., b'\r'] if strip => trim_crs(line),
            _ => line,
        };
        if !line.is_empty() {
            each(line);
        }
        true
    };
    let (blocks, tail) = buf.as_chunks::<64>();
    for block in blocks {
        // The block's offset from its address, so the loop carries no counter.
        let base = block.as_ptr().addr() - buf.as_ptr().addr();
        let mut bits = eq_mask(block, delimiter);
        while let Some(bit) = bits.lowest_one() {
            if !line(&mut start, base + bit as usize) {
                return (start, 0);
            }
            bits &= bits - 1;
        }
    }
    if !tail.is_empty() {
        let base = buf.len() - tail.len();
        let mut bits = buf.last_chunk::<64>().map_or_else(
            || {
                // No byte of the padding is the delimiter.
                let mut padded = [!delimiter; 64];
                padded[..tail.len()].copy_from_slice(tail);
                eq_mask(&padded, delimiter)
            },
            |last| eq_mask(last, delimiter) >> (64 - tail.len()),
        );
        while let Some(bit) = bits.lowest_one() {
            if !line(&mut start, base + bit as usize) {
                return (start, 0);
            }
            bits &= bits - 1;
        }
    }
    (start, buf.len() - start)
}

/// One line, its `\r`s dropped when `strip`, given to `each` unless it is
/// empty.
#[cfg(target_arch = "x86_64")]
#[allow(
    clippy::inline_always,
    reason = "the mask loop gives every line, so a call a line adds its own instructions"
)]
#[inline(always)]
fn give<'b>(line: &'b [u8], strip: bool, each: &mut impl FnMut(&'b [u8])) {
    let line = match line {
        [line @ .., b'\r'] if strip => trim_crs(line),
        _ => line,
    };
    if !line.is_empty() {
        each(line);
    }
}

/// [`delimited`] a 64-byte block at a time, every delimiter in a block from one
/// mask.
#[cfg(target_arch = "x86_64")]
#[allow(
    clippy::inline_always,
    reason = "out of line, a buffer of one line would pay a call for the mask loop"
)]
#[inline(always)]
fn masked<'b>(
    buf: &'b [u8],
    delimiter: u8,
    strip: bool,
    max: usize,
    mut each: impl FnMut(&'b [u8]),
) -> Stop {
    let mut start = 0;
    // One line from `start` to `end`, `false` when it is over the cap.
    let mut line = |start: &mut usize, end: usize| {
        let line = &buf[*start..end];
        if line.len() > max {
            return false;
        }
        *start = end + 1;
        give(line, strip, &mut each);
        true
    };
    let (blocks, tail) = buf.as_chunks::<64>();
    for block in blocks {
        // The block's offset from its address, so the loop carries no counter.
        let base = block.as_ptr().addr() - buf.as_ptr().addr();
        let mut bits = eq_mask(block, delimiter);
        while let Some(bit) = bits.lowest_one() {
            if !line(&mut start, base + bit as usize) {
                return (start, 0);
            }
            bits &= bits - 1;
        }
    }
    if !tail.is_empty() {
        let base = buf.len() - tail.len();
        let mut bits = buf.last_chunk::<64>().map_or_else(
            || padded_mask(tail, delimiter),
            |last| eq_mask(last, delimiter) >> (64 - tail.len()),
        );
        while let Some(bit) = bits.lowest_one() {
            if !line(&mut start, base + bit as usize) {
                return (start, 0);
            }
            bits &= bits - 1;
        }
    }
    (start, buf.len() - start)
}

/// The mask of `tail`, a buffer under 64 bytes, read as a block that no byte of
/// the padding after it matches.
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn padded_mask(tail: &[u8], delimiter: u8) -> u64 {
    let mut padded = [!delimiter; 64];
    padded[..tail.len()].copy_from_slice(tail);
    eq_mask(&padded, delimiter)
}

/// [`delimited`] one line at a time, each end found by `find`, until
/// `SHORT_RUN` short lines in a row hand the rest to `masked_apart`. Out of
/// line, so [`masked`] shares no registers with it.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn skipped<'b>(
    buf: &'b [u8],
    delimiter: u8,
    strip: bool,
    max: usize,
    mut each: impl FnMut(&'b [u8]),
) -> Stop {
    let (mut start, mut short) = (0, 0);
    while let Some(end) = find(buf, start, delimiter) {
        let line = &buf[start..end];
        if line.len() > max {
            return (start, 0);
        }
        start = end + 1;
        give(line, strip, &mut each);
        short = if line.len() < LONG { short + 1 } else { 0 };
        if short == SHORT_RUN {
            let (at, searched) = masked_apart(&buf[start..], delimiter, strip, max, each);
            return (start + at, searched);
        }
    }
    (start, buf.len() - start)
}

/// [`masked`] out of line, for what `skipped` leaves.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn masked_apart<'b>(
    buf: &'b [u8],
    delimiter: u8,
    strip: bool,
    max: usize,
    each: impl FnMut(&'b [u8]),
) -> Stop {
    masked(buf, delimiter, strip, max, each)
}

/// Whether any byte of `step` is the one `wanted` repeats.
#[cfg(target_arch = "x86_64")]
#[inline]
fn any_equal(step: &[u8; LONG], wanted: u8x32) -> bool {
    let (lanes, _) = step.as_chunks::<32>();
    lanes
        .iter()
        .fold(u8x32::ZERO, |hits, lane| {
            hits | u8x32::from(*lane).simd_eq(wanted)
        })
        .to_bitmask()
        != 0
}

/// The offset of the first `delimiter` at or after `from`, read `LONG` bytes a
/// test.
#[cfg(target_arch = "x86_64")]
#[inline]
fn find(buf: &[u8], from: usize, delimiter: u8) -> Option<usize> {
    let wanted = u8x32::splat(delimiter);
    let (steps, tail) = buf[from..].as_chunks::<LONG>();
    for step in steps {
        if any_equal(step, wanted) {
            let base = step.as_ptr().addr() - buf.as_ptr().addr();
            let (lanes, _) = step.as_chunks::<32>();
            for (at, lane) in lanes.iter().enumerate() {
                let bits = u8x32::from(*lane).simd_eq(wanted).to_bitmask();
                if bits != 0 {
                    return Some(base + at * 32 + bits.trailing_zeros() as usize);
                }
            }
        }
    }
    memchr(delimiter, tail).map(|i| buf.len() - tail.len() + i)
}

/// The RFC 6587 octet-counted frames and LF lines at the front of `buf`, as
/// the scanner's `head` reads them: a count of 1 to 9 then digits, one space
/// and `<` is counted, trusted up to `limit`, and any other frame is an LF line
/// with its `\r`s dropped when `strip`. A frame over `max`, a count of 20
/// digits or more, or a frame cut short stops the run at its start.
#[inline]
pub(crate) fn counted<'b>(
    buf: &'b [u8],
    strip: bool,
    max: usize,
    limit: u64,
    mut each: impl FnMut(&'b [u8]),
) -> Stop {
    let mut at = 0;
    loop {
        let rest = &buf[at..];
        let Some(&first) = rest.first() else {
            return (at, 0);
        };
        if matches!(first, b'1'..=b'9') {
            let mut count = u64::from(first - b'0');
            let mut digits = 1;
            while let Some(&d) = rest.get(digits)
                && d.is_ascii_digit()
            {
                // 19 digits always fit a u64, and the step machine reads a longer count.
                if digits == 19 {
                    return (at, 0);
                }
                count = count * 10 + u64::from(d - b'0');
                digits += 1;
            }
            match (rest.get(digits), rest.get(digits + 1)) {
                (Some(b' '), Some(b'<')) if count <= limit => {
                    let from = digits + 1;
                    let Some(record) = usize::try_from(count)
                        .ok()
                        .filter(|&len| len <= max)
                        .and_then(|len| rest.get(from..from.checked_add(len)?))
                    else {
                        return (at, 0);
                    };
                    each(record);
                    at += from + record.len();
                    continue;
                }
                (None, _) | (Some(b' '), None) => return (at, 0),
                _ => {}
            }
        }
        let Some(end) = memchr(b'\n', rest) else {
            return (at, rest.len());
        };
        if end > max {
            return (at, 0);
        }
        let line = if strip {
            trim_crs(&rest[..end])
        } else {
            &rest[..end]
        };
        if !line.is_empty() {
            each(line);
        }
        at += end + 1;
    }
}

/// `line` with the `\r`s at its end dropped.
#[inline]
pub(crate) const fn trim_crs(mut line: &[u8]) -> &[u8] {
    while let [rest @ .., b'\r'] = line {
        line = rest;
    }
    line
}
