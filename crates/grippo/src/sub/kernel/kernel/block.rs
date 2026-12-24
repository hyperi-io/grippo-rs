// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/block.rs
// Purpose:   A 64-byte block's byte masks, one bit a byte
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A 64-byte block's byte masks, by two 32-byte movemasks. NEON has no movemask, so there each mask
//! takes a compare and an AND a lane, and three pairwise adds fold 64 lanes of one bit into 8 bytes,
//! as simdjson's aarch64 code does.

#[cfg(not(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
)))]
use wide::u8x32;

/// The bytes a block holds.
pub const BLOCK: usize = 64;

/// The bytes of `block` equal to `byte`, one bit each. On x86-64 [`masks`] of one byte costs the
/// line splitter 3% more instructions a line.
#[inline]
#[must_use]
pub fn eq_mask(block: &[u8; BLOCK], byte: u8) -> u64 {
    cfg_select! {
        all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
            masks(block, [byte], [0])[0]
        }
        _ => {
            let wanted = u8x32::splat(byte);
            let halves = block.as_chunks::<32>().0.iter().zip([0_u32, 32]);
            halves.fold(0, |bits, (half, shift)| {
                bits | u64::from(u8x32::from(*half).simd_eq(wanted).to_bitmask()) << shift
            })
        }
    }
}

/// For each `i`, the bytes of `block` that equal `wanted[i]` once OR'd with
/// `fold[i]`, one bit each.
#[allow(
    unsafe_code,
    reason = "a #[target_feature] function is called only where its feature is compiled in"
)]
#[inline]
#[must_use]
pub fn masks<const N: usize>(block: &[u8; BLOCK], wanted: [u8; N], fold: [u8; N]) -> [u64; N] {
    cfg_select! {
        all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
            // SAFETY: this arm builds only with `target_feature = "neon"`, so
            // every CPU this binary runs on has NEON.
            unsafe { neon(block, wanted, fold) }
        }
        _ => {
            let halves = block.as_chunks::<32>().0.iter().zip([0_u32, 32]);
            halves.fold([0; N], |bits, (half, shift)| {
                let bytes = u8x32::from(*half);
                std::array::from_fn(|i| {
                    let equal = (bytes | u8x32::splat(fold[i])).simd_eq(u8x32::splat(wanted[i]));
                    bits[i] | u64::from(equal.to_bitmask()) << shift
                })
            })
        }
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[inline]
#[target_feature(enable = "neon")]
fn neon<const N: usize>(block: &[u8; BLOCK], wanted: [u8; N], fold: [u8; N]) -> [u64; N] {
    use std::arch::aarch64::{
        uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vgetq_lane_u64, vorrq_u8, vpaddq_u8,
        vreinterpretq_u64_u8,
    };

    use super::neon::load16;

    let (vectors, _) = block.as_chunks::<16>();
    let lanes: [uint8x16_t; 4] = std::array::from_fn(|i| load16(&vectors[i]));
    let bit = load16(&[1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128]);
    std::array::from_fn(|i| {
        let (wanted, fold) = (vdupq_n_u8(wanted[i]), vdupq_n_u8(fold[i]));
        let [a, b, c, d] = lanes.map(|lane| vandq_u8(vceqq_u8(vorrq_u8(lane, fold), wanted), bit));
        let pairs = vpaddq_u8(vpaddq_u8(a, b), vpaddq_u8(c, d));
        vgetq_lane_u64::<0>(vreinterpretq_u64_u8(vpaddq_u8(pairs, pairs)))
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BLOCK, masks};

    fn reference(block: &[u8; BLOCK], wanted: u8, fold: u8) -> u64 {
        block
            .iter()
            .enumerate()
            .filter(|&(_, &b)| b | fold == wanted)
            .fold(0, |bits, (i, _)| bits | 1 << i)
    }

    /// Every byte value at every place of a block, as the JSON scan folds them.
    #[test]
    fn every_byte_at_every_place() {
        let wanted = *b"\"\\{}";
        let fold = [0, 0, 0x20, 0x20];
        for at in 0..BLOCK {
            for byte in 0..=u8::MAX {
                let mut block = [b'a'; BLOCK];
                block[at] = byte;
                let got = masks(&block, wanted, fold);
                for i in 0..4 {
                    assert_eq!(
                        got[i],
                        reference(&block, wanted[i], fold[i]),
                        "{byte:#04x} at {at}, mask {i}"
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        fn a_mask_is_the_byte_loops(
            block in prop::array::uniform::<_, BLOCK>(any::<u8>()),
            wanted: u8,
            fold: u8,
        ) {
            prop_assert_eq!(masks(&block, [wanted], [fold])[0], reference(&block, wanted, fold));
        }
    }
}
