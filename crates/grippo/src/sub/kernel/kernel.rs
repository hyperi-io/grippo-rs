// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel.rs
// Purpose:   The crate's unsafe module: SIMD class runs, and base64 and hex decoding
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How many bytes at the start of a slice belong to a set of ASCII bytes.
//!
//! This is the one module with `unsafe`, and `trust_me!` opens every block of it. Most are a call
//! to a `#[target_feature]` function, or a vector load or store, which has no safe form that
//! compiles to one instruction.
//!
//! A vector step tests 16 or 32 bytes
//! with two nibble lookups, after aho-corasick's Teddy (`members1`): AVX2 or
//! SSSE3 on x86-64, found at run time, and NEON on aarch64. A byte loop over
//! a 256-entry table takes a run's first bytes, the bytes after the last whole
//! step, and every CPU with no vector tier.
//! `crates/grippo/benches/class_run.rs` measures one against the other by run length.

/// An `unsafe` block that asks for its reason, and tests it in a debug build where it can.
///
/// It takes the reason, then a test of it where one is cheap, then the code. A release build drops
/// the test, and code with no reason doesn't compile.
macro_rules! trust_me {
    ($why:literal, $code:expr $(,)?) => {
        trust_me!($why, true, $code)
    };
    ($why:literal, $check:expr, $code:expr $(,)?) => {{
        const { assert!(!$why.is_empty(), "trust_me! needs a reason") };
        debug_assert!($check, "you said to trust you: {}", $why);
        #[allow(
            unsafe_code,
            reason = "the one place the kernel opens an `unsafe` block"
        )]
        // SAFETY: the caller's reason.
        let trusted = unsafe { $code };
        trusted
    }};
    ($($code:tt)*) => {
        compile_error!("says who? trust_me!(\"the reason\", a test of it, the code)")
    };
}

pub mod base64;
#[cfg(any(
    feature = "format-csv",
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record"
))]
pub mod block;
pub mod digits;
#[cfg(feature = "time")]
pub mod float;
pub mod hex;
pub mod json;
#[cfg(feature = "format-http")]
pub mod lower;
#[cfg(feature = "format-csv")]
pub mod marks;
pub(crate) mod payback;
pub mod pool;
pub mod quoted;
pub(crate) mod route;
#[cfg(feature = "strmatch")]
pub mod run;
pub mod word;

/// Why a base64 or hex decode failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The text breaks the encoding at `offset`.
    Malformed {
        /// Byte offset into the text.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The decoded bytes would pass the cap.
    Limit,
}

/// For each high nibble: its bit, and none for a byte past ASCII.
#[allow(dead_code, reason = "a target with no vector tier reads none")]
const HIGH: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0];

/// The shortest slice a vector step reads.
const STEP: usize = 16;

/// Bytes a class reads by table before its vector steps, where most runs are short.
#[cfg(feature = "strmatch")]
const NEAR: usize = 8;

/// Bytes a run is read back by table before its vector steps, and the bytes in each.
#[cfg(feature = "strmatch")]
const BACK: usize = 32;

/// A set of ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteClass {
    /// Whether each byte value is a member. No byte past ASCII is.
    member: [bool; 256],
    /// For each low nibble: bit `n` is set when byte `n << 4 | low` is a
    /// member.
    low: [u8; 16],
}

impl ByteClass {
    /// The set whose members are the bits of `ascii`, bit `b` for byte `b`.
    #[must_use]
    pub const fn new(ascii: u128) -> Self {
        let mut member = [false; 256];
        let mut low = [0_u8; 16];
        let mut byte = 0_usize;
        while byte < 128 {
            if ascii >> byte & 1 == 1 {
                member[byte] = true;
                low[byte & 15] |= 1 << (byte >> 4);
            }
            byte += 1;
        }
        Self { member, low }
    }

    /// ASCII letters and digits, and the bytes of `extra`.
    #[must_use]
    pub const fn alnum_and(extra: &[u8]) -> Self {
        let mut bits = 0_u128;
        let mut byte = 0_u8;
        while byte < 128 {
            if byte.is_ascii_alphanumeric() {
                bits |= 1 << byte;
            }
            byte += 1;
        }
        let mut k = 0;
        while k < extra.len() {
            bits |= 1 << extra[k];
            k += 1;
        }
        Self::new(bits)
    }

    /// Whether `byte` is a member. A byte past ASCII never is.
    #[must_use]
    pub const fn has(&self, byte: u8) -> bool {
        self.member[byte as usize]
    }

    /// Bytes at the start of `h` that are members. It stops at the first
    /// byte that isn't, a byte past ASCII included.
    ///
    /// Whole steps go by vector where `h` holds one and the CPU has a tier,
    /// and the table takes it from wherever that stopped. A run of a byte
    /// or two costs more this way than by [`Self::run_by_table`], and a run
    /// of 8 or more costs less: `crates/grippo/benches/class_run.rs` has both.
    #[must_use]
    pub fn run(&self, h: &[u8]) -> usize {
        let at = self.whole_steps::<true>(h);
        at + self.run_by_table(h.get(at..).unwrap_or_default())
    }

    /// [`Self::run`] where most runs are a few bytes: the first `NEAR` go by
    /// table.
    #[cfg(feature = "strmatch")]
    #[inline]
    #[must_use]
    pub fn run_near(&self, h: &[u8]) -> usize {
        let near = self.run_by_table(&h[..h.len().min(NEAR)]);
        if near < NEAR {
            return near;
        }
        near + self.run_on(&h[near..])
    }

    /// [`Self::run`] out of line, so a caller's loop over short runs keeps
    /// [`Self::run_near`] inline.
    #[cfg(feature = "strmatch")]
    #[inline(never)]
    fn run_on(&self, h: &[u8]) -> usize {
        self.run(h)
    }

    /// Bytes at the end of `h` that are members.
    #[cfg(feature = "strmatch")]
    #[inline]
    #[must_use]
    pub fn run_back(&self, h: &[u8]) -> usize {
        let len = self.back(&h[h.len() - h.len().min(BACK)..]);
        if len < BACK {
            return len;
        }
        len + self.back_far(&h[..h.len() - BACK])
    }

    /// [`Self::run_back`] a byte at a time.
    #[cfg(feature = "strmatch")]
    #[inline]
    fn back(&self, h: &[u8]) -> usize {
        h.iter().rev().take_while(|&&b| self.has(b)).count()
    }

    /// [`Self::run_back`] by vector steps.
    #[cfg(feature = "strmatch")]
    #[inline(never)]
    fn back_far(&self, h: &[u8]) -> usize {
        let mut rest = h;
        while let Some((before, step)) = rest.split_last_chunk::<BACK>()
            && self.run(step) == BACK
        {
            rest = before;
        }
        h.len() - rest.len() + self.back(rest)
    }

    /// Bytes at the start of `h` before its first member, all of `h` when it
    /// has none. A byte past ASCII is no member.
    #[cfg(feature = "strmatch")]
    #[inline]
    #[must_use]
    pub fn until(&self, h: &[u8]) -> usize {
        let before = |h: &[u8]| h.iter().take_while(|&&b| !self.has(b)).count();
        let near = before(&h[..h.len().min(NEAR)]);
        if near < NEAR {
            return near;
        }
        let at = near + self.whole_steps::<false>(&h[near..]);
        at + before(&h[at..])
    }

    /// How far into `h` whole vector steps go before a byte that is no member
    /// for `IN`, or that is one without it.
    #[cfg_attr(
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        allow(
            clippy::unused_self,
            clippy::missing_const_for_fn,
            reason = "a target with no vector tier takes no step"
        )
    )]
    #[inline]
    fn whole_steps<const IN: bool>(&self, h: &[u8]) -> usize {
        if h.len() < STEP {
            return 0;
        }
        cfg_select! {
            target_arch = "x86_64" => x86::whole_steps::<IN>(&self.low, h),
            all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
                neon::run_steps::<IN>(&self.low, h)
            }
            _ => 0,
        }
    }

    /// [`Self::run`] a byte at a time: the quicker way for a class whose runs
    /// are a few bytes.
    #[must_use]
    pub fn run_by_table(&self, h: &[u8]) -> usize {
        h.iter().take_while(|&&b| self.has(b)).count()
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::HIGH;
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8,
        _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16, _mm_storeu_si128,
        _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256,
        _mm256_movemask_epi8, _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
        _mm256_srli_epi16, _mm256_storeu_si256, _mm256_testz_si256,
    };

    /// How far into `h` whole vector steps go: the place of the first
    /// non-member a step saw (the first member without `IN`), or the end of
    /// the last whole step. 0 on a CPU with no tier.
    pub(super) fn whole_steps<const IN: bool>(low: &[u8; 16], h: &[u8]) -> usize {
        if is_x86_feature_detected!("avx2") {
            return trust_me!("the line above found AVX2", avx2::<IN>(low, h));
        }
        if is_x86_feature_detected!("ssse3") {
            return trust_me!("the line above found SSSE3", ssse3::<IN>(low, h));
        }
        0
    }

    /// Whole steps of 32 bytes, then of 16.
    #[target_feature(enable = "avx2")]
    pub(super) fn avx2<const IN: bool>(low: &[u8; 16], h: &[u8]) -> usize {
        let wide_low = _mm256_broadcastsi128_si256(load16(low));
        let wide_high = _mm256_broadcastsi128_si256(load16(&HIGH));
        let nibble = _mm256_set1_epi8(0x0F);
        let mut at = 0;
        while let Some(step) = h.get(at..).and_then(<[u8]>::first_chunk::<32>) {
            let bytes = load32(step);
            // A shuffle gives 0 for an index past ASCII and reads the low four bits
            // of any other. The high nibble is shifted down and the bits its
            // neighbour lent masked off.
            let by_low = _mm256_shuffle_epi8(wide_low, bytes);
            let high_nibbles = _mm256_and_si256(_mm256_srli_epi16(bytes, 4), nibble);
            let by_high = _mm256_shuffle_epi8(wide_high, high_nibbles);
            if !IN && _mm256_testz_si256(by_low, by_high) == 1 {
                at += 32;
                continue;
            }
            let member = _mm256_and_si256(by_low, by_high);
            // Bit `i` is set when byte `i` of the step is not a member.
            let mut stop = _mm256_movemask_epi8(_mm256_cmpeq_epi8(member, _mm256_setzero_si256()))
                .cast_unsigned();
            if !IN {
                stop = !stop;
            }
            if stop != 0 {
                return at + stop.trailing_zeros() as usize;
            }
            at += 32;
        }
        at + ssse3::<IN>(low, h.get(at..).unwrap_or_default())
    }

    /// Whole steps of 16 bytes.
    #[target_feature(enable = "ssse3")]
    pub(super) fn ssse3<const IN: bool>(low: &[u8; 16], h: &[u8]) -> usize {
        let low = load16(low);
        let high = load16(&HIGH);
        let nibble = _mm_set1_epi8(0x0F);
        let mut at = 0;
        while let Some(step) = h.get(at..).and_then(<[u8]>::first_chunk::<16>) {
            let bytes = load16(step);
            let by_low = _mm_shuffle_epi8(low, bytes);
            let high_nibbles = _mm_and_si128(_mm_srli_epi16(bytes, 4), nibble);
            let by_high = _mm_shuffle_epi8(high, high_nibbles);
            let member = _mm_and_si128(by_low, by_high);
            let mut stop =
                _mm_movemask_epi8(_mm_cmpeq_epi8(member, _mm_setzero_si128())).cast_unsigned();
            if !IN {
                stop ^= 0xFFFF;
            }
            if stop != 0 {
                return at + stop.trailing_zeros() as usize;
            }
            at += 16;
        }
        at
    }

    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn load16(bytes: &[u8; 16]) -> __m128i {
        trust_me!(
            "`bytes` is 16 readable bytes, and this load needs no alignment",
            _mm_loadu_si128(std::ptr::from_ref(bytes).cast())
        )
    }

    #[inline]
    #[target_feature(enable = "avx")]
    pub(super) fn load32(bytes: &[u8; 32]) -> __m256i {
        trust_me!(
            "`bytes` is 32 readable bytes, and this load needs no alignment",
            _mm256_loadu_si256(std::ptr::from_ref(bytes).cast())
        )
    }

    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn store16(dst: &mut [u8; 16], bytes: __m128i) {
        trust_me!(
            "`dst` is 16 writable bytes, and this store needs no alignment",
            _mm_storeu_si128(std::ptr::from_mut(dst).cast(), bytes)
        );
    }

    #[inline]
    #[target_feature(enable = "avx")]
    pub(super) fn store32(dst: &mut [u8; 32], bytes: __m256i) {
        trust_me!(
            "`dst` is 32 writable bytes, and this store needs no alignment",
            _mm256_storeu_si256(std::ptr::from_mut(dst).cast(), bytes)
        );
    }
}

/// The same steps on aarch64, where NEON is part of the base instruction set.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod neon {
    use super::HIGH;
    use std::arch::aarch64::{
        uint8x16_t, vandq_u8, vceqzq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vqtbl1q_u8,
        vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
    };

    /// [`whole_steps`], from a caller that has NEON only by this build's
    /// `cfg`.
    pub(super) fn run_steps<const IN: bool>(low: &[u8; 16], h: &[u8]) -> usize {
        trust_me!(
            "this module builds only with NEON",
            whole_steps::<IN>(low, h)
        )
    }

    /// How far into `h` whole steps of 16 bytes go: the place of the first
    /// non-member a step saw (the first member without `IN`), or the end of
    /// the last whole step.
    #[target_feature(enable = "neon")]
    pub(super) fn whole_steps<const IN: bool>(low: &[u8; 16], h: &[u8]) -> usize {
        let low = load16(low);
        let high = load16(&HIGH);
        let nibble = vdupq_n_u8(0x0F);
        let mut at = 0;
        while let Some(step) = h.get(at..).and_then(<[u8]>::first_chunk::<16>) {
            let bytes = load16(step);
            // A table lookup gives 0 for an index past 15, so the low nibble
            // is masked and the high one shifted down whole.
            let by_low = vqtbl1q_u8(low, vandq_u8(bytes, nibble));
            let by_high = vqtbl1q_u8(high, vshrq_n_u8::<4>(bytes));
            // 0xFF in each lane whose byte is not a member.
            let outside = vceqzq_u8(vandq_u8(by_low, by_high));
            // Four bits a lane, as memchr's aarch64 code does in place of a
            // movemask.
            let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                vreinterpretq_u16_u8(outside),
            )));
            if !IN {
                mask = !mask;
            }
            if mask != 0 {
                return at + (mask.trailing_zeros() / 4) as usize;
            }
            at += 16;
        }
        at
    }

    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) fn load16(bytes: &[u8; 16]) -> uint8x16_t {
        trust_me!(
            "`bytes` is 16 readable bytes, and this load needs no alignment",
            vld1q_u8(bytes.as_ptr())
        )
    }
}

#[cfg(test)]
mod tests;
