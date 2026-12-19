// Project:   grippo
// File:      crates/grippo/src/sub/json/json.rs
// Purpose:   Raw JSON bytes read with no value tree: paths, key edits, literal rows and a depth guard
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Raw JSON bytes read with no value tree: many field paths in one pass,
//! top-level key edits, a literal index and a depth guard for untrusted JSON.
//!
//! `Paths` reads many field paths from a raw record in one pass, and
//! `LiteralRowSet` answers many `path equals literal` rows over those reads.
//! `KeyIndex` finds a record's top-level keys, and strips and sets them on its
//! raw bytes, and `unwrap_strings` writes the strings that hold JSON as that JSON.
//!
//! A recursive JSON parser uses stack for every level of nesting, so a
//! payload of nothing but open brackets can exhaust it. [`depth_within`]
//! answers "does this nest deeper than a bound" without recursion, for a
//! caller to run before a recursive parse: a parse into a value tree, or a
//! lazy read that recurses into nested values. grippo's own NDJSON parser
//! counts depth as it reads and doesn't need it.

#[cfg(not(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
)))]
use wide::u8x32;

use crate::sub::core::escape::{Spelling, escape_pieces};
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
use crate::sub::kernel::kernel::block::masks;

mod closer;
mod keys;
mod literals;
mod paths;
mod unwrap;
pub use crate::sub::json::path::{MAX_DOTTED_PARTS, Path, PathError};
pub use closer::{Closed, Closer};
pub use keys::{
    Edit, KeyError, KeyIndex, Member, Members, Park, RepeatedKey, Spliced, Text, read_keys,
    repeated_key,
};
#[cfg(feature = "json-compare-number")]
pub use literals::number_form;
pub use literals::{Compare, LiteralRowSet, Scalar};
#[doc(hidden)]
pub use paths::in_range;
pub use paths::{Kind, Paths, Raw, Slot, Slots, Values, Wanted};
pub use unwrap::unwrap_strings;

/// The nesting depth grippo accepts. Log records are shallow: 64 is well above
/// real data and well under a stack hazard.
pub const MAX_DEPTH: usize = 64;

/// Calls `put` with the pieces of `text` written as a JSON string, quotes
/// included: the runs that need no escape as they are, and each escape as
/// `serde_json` writes it. A caller appends the pieces to a `String` or a
/// `Vec<u8>` as it likes.
#[doc(hidden)]
pub fn string_pieces(text: &str, mut put: impl FnMut(&str)) {
    put("\"");
    escape_pieces(text, Spelling::Named, &mut put);
    put("\"");
}

/// Bytes classified per step, one bit each in a `u64` mask.
const BLOCK: usize = 64;

/// The bytes of `block` equal to `byte`, one bit each.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[inline]
pub(crate) fn eq_mask(block: &[u8; BLOCK], byte: u8) -> u64 {
    let [bits] = masks(block, [byte], [0]);
    bits
}

/// The bytes of `block` equal to `byte`, one bit each.
#[cfg(not(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
)))]
#[inline]
pub(crate) fn eq_mask(block: &[u8; BLOCK], byte: u8) -> u64 {
    let wanted = u8x32::splat(byte);
    let (halves, _) = block.as_chunks::<32>();
    halves
        .iter()
        .zip([0_u32, 32])
        .fold(0, |bits, (half, shift)| {
            bits | u64::from(u8x32::from(*half).simd_eq(wanted).to_bitmask()) << shift
        })
}

/// Every odd bit position, which tells an odd run of backslashes from an even one.
const ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;

/// The bytes of a block a backslash escapes, given its backslashes and
/// whether the block opens escaped, 1 or 0, and whether the next block opens
/// escaped. A byte is escaped when an odd run of backslashes precedes it
/// (simdjson's escape scanner).
#[inline]
const fn escapes(backslashes: u64, carried: u64) -> (u64, u64) {
    if backslashes == 0 {
        return (carried, 0);
    }
    let potential = backslashes & !carried;
    let codes = ((potential << 1) | ODD_BITS).wrapping_sub(potential) ^ ODD_BITS;
    (codes ^ (backslashes | carried), (codes & backslashes) >> 63)
}

/// `true` if the JSON payload nests no deeper than `max`.
///
/// Counts `{` and `[` outside strings, honouring `\` escapes inside strings. A
/// close with nothing open saturates at zero. It runs ahead of the parser and
/// validates nothing: malformed JSON, unbalanced brackets, unterminated strings
/// and non-UTF-8 bytes all get an answer, and the parser that runs next rejects
/// what is malformed.
///
/// Classifies 64 bytes per step into bitmasks and walks only the brackets
/// outside strings. Iterative, so stack-safe at any depth, and it returns at the
/// first block that passes `max`, so a pathological payload costs `O(max)`, not
/// `O(len)`. A backslash outside a string escapes nothing, which the masks
/// cannot express, so the rest of such a payload is read a byte at a time.
///
/// # Examples
///
/// ```
/// use grippo::json::{MAX_DEPTH, depth_within};
///
/// let record = br#"{"user":{"name":"a \"[{\" b"},"tags":["x","y"]}"#;
/// assert!(depth_within(record, MAX_DEPTH));
///
/// // 100,000 unclosed arrays: refused after the first two 64-byte blocks.
/// let hostile = vec![b'['; 100_000];
/// assert!(!depth_within(&hostile, MAX_DEPTH));
/// ```
#[must_use]
pub fn depth_within(payload: &[u8], max: usize) -> bool {
    bracket_scan::<false>(payload, max) == Brackets::Open
}

/// What the brackets outside strings of a payload come to, read as
/// [`depth_within`] reads them: whether the first container it opens closes,
/// or a container opens past `max` deep first.
#[must_use]
pub fn brackets(payload: &[u8], max: usize) -> Brackets {
    bracket_scan::<true>(payload, max)
}

/// What [`brackets`] finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Brackets {
    /// The first container the payload opens closes.
    Closes,
    /// A container opens past the bound before that.
    TooDeep,
    /// Neither, by the payload's end.
    Open,
}

/// The scan of `payload`'s brackets, stopping where the first container
/// closes when `ROOT` is set.
fn bracket_scan<const ROOT: bool>(payload: &[u8], max: usize) -> Brackets {
    let (blocks, tail) = payload.as_chunks::<BLOCK>();
    let mut scan = Scan::default();
    for (i, block) in blocks.iter().enumerate() {
        match scan.block::<ROOT>(Classes::of(block), max) {
            Step::Within => {}
            Step::Done(found) => return found,
            Step::Irregular => return scan.bytes::<ROOT>(&payload[i * BLOCK..], max),
        }
    }
    if tail.is_empty() {
        return Brackets::Open;
    }
    let classes = payload.last_chunk::<BLOCK>().map_or_else(
        || {
            // A zero byte is in no class, so the padding changes nothing.
            let mut padded = [0; BLOCK];
            padded[..tail.len()].copy_from_slice(tail);
            Classes::of(&padded)
        },
        // Re-read the last 64 bytes and shift out the ones already scanned.
        |last| Classes::of(last).skip(BLOCK - tail.len()),
    );
    match scan.block::<ROOT>(classes, max) {
        Step::Within => Brackets::Open,
        Step::Done(found) => found,
        Step::Irregular => scan.bytes::<ROOT>(tail, max),
    }
}

/// One bit per byte of a block for each byte class the scan reads.
#[derive(Clone, Copy)]
struct Classes {
    quotes: u64,
    backslashes: u64,
    opens: u64,
    closes: u64,
}

impl Classes {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    #[inline]
    fn of(block: &[u8; BLOCK]) -> Self {
        // `[` and `{` differ only in bit 5, as do `]` and `}`.
        let [quotes, backslashes, opens, closes] = masks(block, *b"\"\\{}", [0, 0, 0x20, 0x20]);
        Self {
            quotes,
            backslashes,
            opens,
            closes,
        }
    }

    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )))]
    #[inline]
    fn of(block: &[u8; BLOCK]) -> Self {
        let quote = u8x32::splat(b'"');
        let backslash = u8x32::splat(b'\\');
        // `[` and `{` differ only in bit 5, as do `]` and `}`.
        let fold = u8x32::splat(0x20);
        let open = u8x32::splat(b'{');
        let close = u8x32::splat(b'}');
        let mut classes = Self {
            quotes: 0,
            backslashes: 0,
            opens: 0,
            closes: 0,
        };
        let (halves, _) = block.as_chunks::<32>();
        for (half, shift) in halves.iter().zip([0_u32, 32]) {
            let bytes = u8x32::from(*half);
            let folded = bytes | fold;
            classes.quotes |= u64::from(bytes.simd_eq(quote).to_bitmask()) << shift;
            classes.backslashes |= u64::from(bytes.simd_eq(backslash).to_bitmask()) << shift;
            classes.opens |= u64::from(folded.simd_eq(open).to_bitmask()) << shift;
            classes.closes |= u64::from(folded.simd_eq(close).to_bitmask()) << shift;
        }
        classes
    }

    /// Drops the first `seen` bytes, which an earlier block already scanned.
    #[inline]
    const fn skip(self, seen: usize) -> Self {
        Self {
            quotes: self.quotes >> seen,
            backslashes: self.backslashes >> seen,
            opens: self.opens >> seen,
            closes: self.closes >> seen,
        }
    }
}

/// Scan state carried from one block to the next.
#[derive(Default)]
struct Scan {
    depth: usize,
    /// All ones while a string is open across a block boundary.
    in_string: u64,
    /// 1 when a backslash ending the last block escapes this block's first byte.
    escaped: u64,
}

/// What one block did to the scan.
enum Step {
    Within,
    /// The scan's answer: past the bound, or the first container closed.
    Done(Brackets),
    /// A backslash outside a string: the byte scan takes over from this block.
    Irregular,
}

impl Scan {
    #[inline]
    const fn block<const ROOT: bool>(&mut self, classes: Classes, max: usize) -> Step {
        let Classes {
            quotes,
            backslashes,
            opens,
            closes,
        } = classes;
        let (escaped, next_escaped) = escapes(backslashes, self.escaped);
        // Set from each opening quote up to, not including, its closing quote.
        let strings = prefix_xor(quotes & !escaped) ^ self.in_string;
        if backslashes & !strings != 0 {
            return Step::Irregular;
        }
        if let Some(found) = self.walk::<ROOT>(opens & !strings, closes & !strings, max) {
            return Step::Done(found);
        }
        self.in_string = 0_u64.wrapping_sub(strings >> 63);
        self.escaped = next_escaped;
        Step::Within
    }

    /// Applies one block's brackets in order: the answer once the depth passes
    /// `max`, or under `ROOT` once a close takes it from 1 to 0.
    #[inline]
    const fn walk<const ROOT: bool>(
        &mut self,
        opens: u64,
        closes: u64,
        max: usize,
    ) -> Option<Brackets> {
        let n_open = opens.count_ones() as usize;
        let n_close = closes.count_ones() as usize;
        // No open can pass `max`, and no close can reach zero, or under `ROOT`
        // close the first container, so the counts alone are exact.
        let closes_none = if ROOT {
            n_close < self.depth
        } else {
            n_close <= self.depth
        };
        if closes_none && n_open <= max - self.depth {
            self.depth = self.depth + n_open - n_close;
            return None;
        }
        let mut marks = opens | closes;
        while marks != 0 {
            if (opens >> marks.trailing_zeros()) & 1 == 0 {
                if ROOT && self.depth == 1 {
                    return Some(Brackets::Closes);
                }
                self.depth = self.depth.saturating_sub(1);
            } else {
                self.depth += 1;
                if self.depth > max {
                    return Some(Brackets::TooDeep);
                }
            }
            marks &= marks - 1;
        }
        None
    }

    /// The byte-at-a-time scan, resumed from this state.
    fn bytes<const ROOT: bool>(&self, rest: &[u8], max: usize) -> Brackets {
        let mut depth = self.depth;
        let mut in_string = self.in_string != 0;
        let mut escaped = self.escaped != 0;
        for &b in rest {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max {
                        return Brackets::TooDeep;
                    }
                }
                b'}' | b']' => {
                    if ROOT && depth == 1 {
                        return Brackets::Closes;
                    }
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        Brackets::Open
    }
}

/// Bit `i` of the result is the parity of the set bits at or below `i`.
#[inline]
const fn prefix_xor(mut bits: u64) -> u64 {
    bits ^= bits << 1;
    bits ^= bits << 2;
    bits ^= bits << 4;
    bits ^= bits << 8;
    bits ^= bits << 16;
    bits ^= bits << 32;
    bits
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn string_pieces_escape_quotes_and_controls() {
        let mut out = String::new();
        string_pieces("a\"b\n\u{1}", |piece| out.push_str(piece));
        assert_eq!(out, r#""a\"b\n\u0001""#);
    }

    #[test]
    fn brackets_find_the_first_container() {
        assert_eq!(brackets(br#"{"a":"}"} x"#, MAX_DEPTH), Brackets::Closes);
        assert_eq!(brackets(br#"{"a":{"b":"}"#, MAX_DEPTH), Brackets::Open);
        assert_eq!(brackets(&[b'['; 70], MAX_DEPTH), Brackets::TooDeep);
    }

    #[test]
    fn flat_and_shallow_pass() {
        assert!(depth_within(br"{}", 64));
        assert!(depth_within(br#"{"a":1,"b":[1,2,3]}"#, 64));
        assert!(depth_within(br#"{"a":{"b":{"c":1}}}"#, 64));
    }

    #[test]
    fn exactly_at_bound_passes_one_over_fails() {
        // depth 3 with max 3 is OK. Depth 4 with max 3 is rejected.
        assert!(depth_within(br"[[[1]]]", 3));
        assert!(!depth_within(br"[[[[1]]]]", 3));
    }

    #[test]
    fn braces_inside_strings_do_not_count() {
        // The string value contains many braces but real depth is 1.
        assert!(depth_within(br#"{"k":"{{{{{{{{[[[[["}"#, 2));
    }

    #[test]
    fn escaped_quote_keeps_string_open() {
        // The escaped quote does not close the string, so the trailing braces
        // stay inside it and do not add depth.
        assert!(depth_within(br#"{"k":"a\"{{{{{"}"#, 2));
    }

    #[test]
    fn pathological_depth_is_rejected_cheaply() {
        // 5000 nested arrays -> rejected well before the end (O(max), no panic,
        // no recursion).
        let mut deep = vec![b'['; 5000];
        deep.extend_from_slice(b"1");
        deep.extend(std::iter::repeat_n(b']', 5000));
        assert!(!depth_within(&deep, MAX_DEPTH));
    }

    fn nested(open: &str, close: &str, depth: usize) -> Vec<u8> {
        let mut payload = open.repeat(depth).into_bytes();
        payload.extend_from_slice(b"1");
        payload.extend_from_slice(close.repeat(depth).as_bytes());
        payload
    }

    /// `n` filler bytes, then `tail`.
    fn after(n: usize, tail: &[u8]) -> Vec<u8> {
        let mut payload = vec![b'x'; n];
        payload.extend_from_slice(tail);
        payload
    }

    #[test]
    fn empty_payload_passes() {
        assert!(depth_within(b"", 0));
        assert!(depth_within(b"", MAX_DEPTH));
    }

    #[test]
    fn object_nesting_at_the_default_bound() {
        assert!(depth_within(&nested("{\"a\":", "}", MAX_DEPTH), MAX_DEPTH));
        assert!(!depth_within(
            &nested("{\"a\":", "}", MAX_DEPTH + 1),
            MAX_DEPTH
        ));
    }

    #[test]
    fn sibling_containers_do_not_add_up() {
        // Depth is how far down the payload goes, not how many containers it has.
        let wide = format!("[{}]", vec!["[[1]]"; 1000].join(","));
        assert!(depth_within(wide.as_bytes(), 3));
    }

    #[test]
    fn an_escaped_backslash_closes_the_string() {
        // `\\` is one literal backslash, so the quote after it ends the string
        // and the brackets that follow are structure.
        assert!(!depth_within(br#"["\\"[[[1]]]]"#, 3));
    }

    #[test]
    fn pathological_depth_is_refused() {
        for depth in [5_000, 20_000, 100_000] {
            assert!(!depth_within(&nested("[", "]", depth), MAX_DEPTH));
            assert!(!depth_within(&nested("{\"a\":", "}", depth), MAX_DEPTH));
        }
    }

    #[test]
    fn a_backslash_outside_a_string_escapes_nothing() {
        // Outside a string the backslash is skipped, so the quote opens a string that hides the brackets.
        let payload = format!("[\\\"{}", "[".repeat(200));
        assert!(depth_within(payload.as_bytes(), 1));
        assert!(reference(payload.as_bytes(), 1));
    }

    #[test]
    fn a_close_with_nothing_open_does_not_go_below_zero() {
        // Extra closes saturate at zero, so they cannot bank headroom for later opens.
        let payload = format!("{}{}", "]".repeat(70), "[".repeat(4));
        assert!(!depth_within(payload.as_bytes(), 3));
        assert!(!reference(payload.as_bytes(), 3));
    }

    #[test]
    fn a_quote_ending_a_lane_or_block_opens_and_closes_a_string() {
        for edge in [15, 31, 63, 127] {
            // Opening quote is the last byte of the lane or block: the brackets after it are string.
            let opened = after(edge, br#""[[[["#);
            assert!(depth_within(&opened, 0), "edge {edge}");
            // Closing quote is the last byte: the brackets after it are structure.
            let mut closed = vec![b'"'];
            closed.extend(std::iter::repeat_n(b'a', edge - 1));
            closed.extend_from_slice(br#""[["#);
            assert!(depth_within(&closed, 2), "edge {edge}");
            assert!(!depth_within(&closed, 1), "edge {edge}");
            for max in 0..4 {
                agrees(&opened, max);
                agrees(&closed, max);
            }
        }
    }

    #[test]
    fn a_backslash_ending_a_lane_or_block_escapes_the_next_byte() {
        for edge in [15, 31, 63, 127] {
            // The string opens at byte 0 and the backslash is the last byte before the edge.
            let mut one = vec![b'"'];
            one.extend(std::iter::repeat_n(b'a', edge - 1));
            one.extend_from_slice(br#"\"[[["#);
            assert!(depth_within(&one, 0), "edge {edge}");
            // Two backslashes end the edge: the quote after them closes the string.
            let mut two = vec![b'"'];
            two.extend(std::iter::repeat_n(b'a', edge - 2));
            two.extend_from_slice(br#"\\"[[["#);
            assert!(!depth_within(&two, 2), "edge {edge}");
            assert!(depth_within(&two, 3), "edge {edge}");
            for max in 0..4 {
                agrees(&one, max);
                agrees(&two, max);
            }
        }
    }

    #[test]
    fn backslash_runs_across_a_block_edge_keep_their_parity() {
        for run in 1..=9_usize {
            for before_edge in 1..=run {
                // The run starts `before_edge` bytes before byte 64, so it ends on or past the edge.
                let mut payload = vec![b'"'];
                payload.extend(std::iter::repeat_n(b'a', 64 - before_edge - 1));
                payload.extend(std::iter::repeat_n(b'\\', run));
                payload.extend_from_slice(br#""[["#);
                // An odd run escapes the quote, which keeps the brackets inside the string.
                assert_eq!(
                    depth_within(&payload, 1),
                    run % 2 == 1,
                    "run {run}, {before_edge} before the edge"
                );
                for max in 0..4 {
                    agrees(&payload, max);
                }
            }
        }
    }

    #[test]
    fn an_unterminated_string_hides_everything_after_it() {
        assert!(depth_within(br#"{"a":"[[[[[[[["#, 1));
        let long = format!(r#"{{"a":"{}"#, "[{".repeat(200));
        assert!(depth_within(long.as_bytes(), 1));
        let trailing_escape = format!(r#"{{"a":"{}\"#, "x".repeat(126));
        assert!(depth_within(trailing_escape.as_bytes(), 1));
        for payload in [long.as_bytes(), trailing_escape.as_bytes()] {
            for max in 0..4 {
                agrees(payload, max);
            }
        }
    }

    #[test]
    fn only_open_brackets_add_depth_for_every_byte_value() {
        for b in 0_u8..=u8::MAX {
            // A run of one byte value, long enough to fill two blocks and a tail.
            let payload = vec![b; 150];
            assert_eq!(
                depth_within(&payload, 0),
                b != b'[' && b != b'{',
                "byte {b:#04x}"
            );
            for max in 0..4 {
                agrees(&payload, max);
            }
        }
    }

    #[test]
    fn bytes_past_ascii_are_filler_inside_and_outside_strings() {
        for b in 0x80_u8..=u8::MAX {
            let mut outside = vec![b'['];
            outside.extend(std::iter::repeat_n(b, 100));
            outside.push(b']');
            assert!(depth_within(&outside, 1), "byte {b:#04x}");
            assert!(!depth_within(&outside, 0), "byte {b:#04x}");
            let mut inside = b"[\"".to_vec();
            inside.extend(std::iter::repeat_n(b, 100));
            inside.extend_from_slice(b"\"[]]");
            assert!(depth_within(&inside, 2), "byte {b:#04x}");
            assert!(!depth_within(&inside, 1), "byte {b:#04x}");
        }
    }

    /// The byte-at-a-time guard whose verdicts the block scan must reproduce.
    fn reference(payload: &[u8], max: usize) -> bool {
        let mut depth: usize = 0;
        let mut in_string = false;
        let mut escaped = false;
        for &b in payload {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max {
                        return false;
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        true
    }

    /// The byte-at-a-time reading [`brackets`] must reproduce.
    fn reference_brackets(payload: &[u8], max: usize) -> Brackets {
        let mut depth: usize = 0;
        let mut in_string = false;
        let mut escaped = false;
        for &b in payload {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max {
                        return Brackets::TooDeep;
                    }
                }
                b'}' | b']' if depth == 1 => return Brackets::Closes,
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        Brackets::Open
    }

    fn agrees(payload: &[u8], max: usize) {
        let shown = String::from_utf8_lossy(payload);
        assert_eq!(
            depth_within(payload, max),
            reference(payload, max),
            "max {max}, payload {shown:?}"
        );
        assert_eq!(
            brackets(payload, max),
            reference_brackets(payload, max),
            "brackets, max {max}, payload {shown:?}"
        );
    }

    /// The corpus's JSON records, whole, cut at every eighth of their length,
    /// and with a byte replaced by each structural byte at a spread of places.
    #[test]
    fn brackets_agree_on_corpus_records_cut_and_mutated() {
        let mut records = 0;
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
            let bytes = r.bytes;
            records += 1;
            for eighth in 0..=8 {
                agrees(&bytes[..bytes.len() * eighth / 8], MAX_DEPTH);
            }
            for at in (0..bytes.len()).step_by(bytes.len() / 7 + 1) {
                for &b in b"{}[]\"\\" {
                    let mut mutated = bytes.to_vec();
                    mutated[at] = b;
                    agrees(&mutated, MAX_DEPTH);
                    agrees(&mutated[..=at], 2);
                }
            }
        });
        assert!(records > 100, "{records} corpus records");
    }

    /// Every byte the scan reads specially, plus filler, so short strings hit every transition.
    const STRUCTURAL: &[u8] = b"{}[]\"\\x:, 1";

    /// The structural bytes with backslashes weighted up and three bytes past ASCII.
    const EDGE_ALPHABET: &[u8] = b"{}[]\"\\\\\\x \x80\xdb\xfb";

    /// Lengths either side of the 16-byte lane, the 32-byte half and the 64-byte block edges.
    const EDGE_LENGTHS: &[usize] = &[
        0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 191, 192, 193,
    ];

    /// Cases per differential property.
    const CASES: u32 = 4096;

    /// Cases for generated JSON, whose recursive generator costs far more per case than the scan.
    const JSON_CASES: u32 = 1024;

    /// A bound: the edges 0, 1 and 2, the default, or anywhere up to twice the default.
    fn bound() -> impl Strategy<Value = usize> {
        prop_oneof![
            Just(0_usize),
            Just(1_usize),
            Just(2_usize),
            Just(MAX_DEPTH),
            0_usize..130,
        ]
    }

    /// A structural byte, a run of one to nine backslashes, a byte past ASCII, or filler.
    fn token() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            4 => prop::sample::select(b"{}[]\"".as_slice()).prop_map(|b| vec![b]),
            3 => (1_usize..10).prop_map(|n| vec![b'\\'; n]),
            1 => (0x80_u8..=u8::MAX).prop_map(|b| vec![b]),
            2 => prop::sample::select(b"x:, 1".as_slice()).prop_map(|b| vec![b]),
        ]
    }

    /// JSON of random shape and depth, with brackets, quotes and backslashes inside strings.
    fn json_value() -> impl Strategy<Value = String> {
        let string = "[a-z{}\\[\\]\"\\\\]{0,12}".prop_map(|s| {
            let mut out = String::from("\"");
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        });
        let leaf = prop_oneof![Just("1".to_string()), Just("null".to_string()), string];
        leaf.prop_recursive(120, 4000, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6)
                    .prop_map(|items| format!("[{}]", items.join(","))),
                prop::collection::vec(("[a-z\\[{\"\\\\]{0,6}", inner), 0..6).prop_map(|fields| {
                    let body: Vec<String> = fields
                        .into_iter()
                        .map(|(key, value)| format!("{key:?}:{value}"))
                        .collect();
                    format!("{{{}}}", body.join(","))
                }),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(CASES))]

        #[test]
        fn block_scan_agrees_on_arbitrary_bytes(
            payload in prop::collection::vec(any::<u8>(), 0..700),
            max in bound(),
        ) {
            agrees(&payload, max);
        }

        #[test]
        fn block_scan_agrees_on_structural_bytes(
            payload in prop::collection::vec(prop::sample::select(STRUCTURAL), 0..700),
            max in bound(),
        ) {
            agrees(&payload, max);
        }

        #[test]
        fn block_scan_agrees_on_backslash_runs_and_structure(
            tokens in prop::collection::vec(token(), 0..160),
            max in bound(),
        ) {
            agrees(&tokens.concat(), max);
        }

        #[test]
        fn block_scan_agrees_either_side_of_lane_and_block_edges(
            payload in prop::sample::select(EDGE_LENGTHS)
                .prop_flat_map(|len| prop::collection::vec(prop::sample::select(EDGE_ALPHABET), len)),
            max in bound(),
        ) {
            agrees(&payload, max);
        }

        #[test]
        fn block_scan_agrees_on_deep_and_mismatched_nesting(
            depth in 0_usize..400,
            offset in 0_usize..130,
            max in 0_usize..300,
            opens in prop::sample::select(vec!["[", "{\"a\":", "{"]),
            closes in prop::sample::select(vec!["]", "}"]),
        ) {
            let payload = format!("{}{}1{}", " ".repeat(offset), opens.repeat(depth), closes.repeat(depth));
            agrees(payload.as_bytes(), max);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(JSON_CASES))]

        #[test]
        fn block_scan_agrees_on_generated_json(json in json_value(), max in bound()) {
            agrees(json.as_bytes(), max);
        }
    }

    #[test]
    fn block_scan_agrees_on_every_short_string_across_lane_and_block_edges() {
        let alphabet = b"{]\"\\x[";
        for len in 0..=5_u32 {
            for n in 0..alphabet.len().pow(len) {
                let mut s = Vec::new();
                let mut k = n;
                for _ in 0..len {
                    s.push(alphabet[k % alphabet.len()]);
                    k /= alphabet.len();
                }
                for offset in [0, 15, 16, 31, 32, 33, 59, 62, 63, 64, 65, 123, 127, 128] {
                    let payload = after(offset, &s);
                    for max in 0..4 {
                        agrees(&payload, max);
                    }
                }
            }
        }
    }
}
