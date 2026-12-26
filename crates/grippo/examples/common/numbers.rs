// Project:   grippo
// File:      crates/grippo/examples/common/numbers.rs
// Purpose:   Numbers of a set length from a fixed generator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// `count` numbers of `len` digits with no leading zero, the same ones each run.
pub fn numbers(count: usize, len: usize) -> Vec<String> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ len as u64;
    (0..count)
        .map(|_| {
            (0..len)
                .map(|at| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let r = u8::try_from((state >> 33) % 10).unwrap();
                    char::from(b'0' + if at == 0 { 1 + r % 9 } else { r })
                })
                .collect()
        })
        .collect()
}
