// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/tests.rs
// Purpose:   Tests for the kernel: every tier against the byte loop, and base64 and hex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use proptest::prelude::*;

use super::ByteClass;

/// The tiers of `[avx2, ssse3]` this CPU can run, by name.
#[cfg(target_arch = "x86_64")]
fn on_this_cpu<T>([avx2, ssse3]: [T; 2]) -> Vec<(&'static str, T)> {
    [
        ("avx2", avx2, is_x86_feature_detected!("avx2")),
        ("ssse3", ssse3, is_x86_feature_detected!("ssse3")),
    ]
    .into_iter()
    .filter_map(|(name, tier, has)| has.then_some((name, tier)))
    .collect()
}

/// One tier's run, by a class's low-nibble table.
type Tier = fn(&[u8; 16], &[u8]) -> usize;

/// Each vector tier this CPU can run, by name: its steps over members, and those up to the first.
#[allow(
    unsafe_code,
    reason = "a #[target_feature] function is called only after its feature is detected"
)]
fn tiers() -> Vec<(&'static str, [Tier; 2])> {
    cfg_select! {
        target_arch = "x86_64" => {
            use super::x86::{avx2, ssse3};
            // SAFETY: `on_this_cpu` keeps a tier only where this CPU has its feature.
            on_this_cpu::<[Tier; 2]>([
                [|l, h| unsafe { avx2::<true>(l, h) }, |l, h| unsafe { avx2::<false>(l, h) }],
                [|l, h| unsafe { ssse3::<true>(l, h) }, |l, h| unsafe { ssse3::<false>(l, h) }],
            ])
        }
        all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
            use super::neon::run_steps;
            vec![("neon", [run_steps::<true>, run_steps::<false>])]
        }
        _ => Vec::new(),
    }
}

/// The run by every path this host can take: the dispatching one, and each
/// vector tier called directly with the byte loop after it.
fn runs(class: &ByteClass, h: &[u8]) -> Vec<(&'static str, usize)> {
    let mut all = vec![("dispatch", class.run(h))];
    for (name, [tier, until]) in tiers() {
        let at = until(&class.low, h);
        let before = h.iter().take_while(|&&b| !class.has(b)).count();
        let steps = h.len() - h.len() % 16;
        assert_eq!(at, before.min(steps), "{name} until on {h:?}");
        let at = tier(&class.low, h);
        // A tier stops at a non-member or where the last whole step ends.
        assert!(at <= h.len(), "{name} went past the slice");
        assert!(
            at == h.len() - h.len() % 16 || !class.has(h[at]),
            "{name} stopped at a member before its last whole step"
        );
        all.push((name, at + class.run_by_table(&h[at..])));
    }
    all
}

/// The reference: a bit test a byte, written apart from the kernel's own.
fn reference(ascii: u128, h: &[u8]) -> usize {
    h.iter()
        .take_while(|&&b| b < 0x80 && ascii >> b & 1 == 1)
        .count()
}

fn agrees(ascii: u128, h: &[u8]) {
    let class = ByteClass::new(ascii);
    let want = reference(ascii, h);
    assert_eq!(class.run_by_table(h), want, "table on {h:?}");
    for (name, got) in runs(&class, h) {
        assert_eq!(got, want, "{name} on {h:?} with set {ascii:#x}");
    }
    #[cfg(feature = "strmatch")]
    {
        let before = h.iter().take_while(|&&b| !class.has(b)).count();
        assert_eq!(class.until(h), before, "until on {h:?} with set {ascii:#x}");
        runs_agree(ascii, h);
    }
}

/// Each way to read a [`Run`](super::run::Run) against a byte loop, from both ends of `h`.
#[cfg(feature = "strmatch")]
fn runs_agree(ascii: u128, h: &[u8]) {
    use super::run::{Run, Stop};

    let flipped: Vec<u8> = h.iter().rev().copied().collect();
    for (min, max) in [(0, usize::MAX), (1, 1), (2, 20), (18, 18), (40, 70)] {
        let room = &h[..h.len().min(max)];
        let len = reference(ascii, room);
        for wide in [false, true] {
            let run = Run {
                class: ByteClass::new(ascii),
                wide,
                pairs: None,
                long: false,
                min,
                max,
            };
            let want = if wide && room.get(len).is_some_and(|&b| b >= 0x80) {
                Err(Stop::Wide)
            } else if len < min {
                Err(Stop::Miss(len))
            } else {
                Ok(len)
            };
            let all = reference(ascii, h);
            let past = wide && h.get(all).is_some_and(|&b| b >= 0x80);
            assert_eq!(
                run.held_back(&flipped),
                (!past).then_some(all),
                "held on {h:?}"
            );
            assert_eq!(run.read(h), want, "{min}..={max} on {h:?}");
            assert_eq!(run.read_back(&flipped), want, "back {min}..={max} on {h:?}");
        }
    }
}

#[cfg(feature = "strmatch")]
#[test]
fn a_run_of_any_long_character_reads_whole_ones_alone() {
    use super::run::{Run, Stop};

    let run = Run {
        class: ByteClass::new(!(1 << b'"')),
        wide: true,
        pairs: Some(Box::new([!0; 16])),
        long: true,
        min: 0,
        max: usize::MAX,
    };
    for (h, want) in [
        ("a\u{2019}b\"".as_bytes(), Ok(5)),
        ("\u{e9}\u{4e2d}\u{1f600}\"".as_bytes(), Ok(9)),
        (b"a\xe2\x80", Err(Stop::Wide)),
        (b"\xed\xa0\x80", Err(Stop::Wide)),
        (b"\xf5\x80\x80\x80", Err(Stop::Wide)),
        (b"\xff\"", Err(Stop::Wide)),
    ] {
        assert_eq!(run.read(h), want, "{h:x?}");
    }
}

/// `\u{e8}` and `\u{e9}` share a first byte.
#[cfg(feature = "strmatch")]
#[test]
fn a_run_ends_at_a_two_byte_character_out_of_its_class() {
    use super::run::Run;

    let mut pairs = Box::new([0; 16]);
    pairs[0xe9 / 128] = 1 << (0xe9 % 128);
    let run = Run {
        class: ByteClass::new(0),
        wide: true,
        pairs: Some(pairs),
        long: false,
        min: 0,
        max: usize::MAX,
    };
    assert_eq!(run.read("\u{e9}\u{e8}".as_bytes()), Ok(2));
    assert_eq!(run.read_back("\u{e9}\u{e8}".as_bytes()), Ok(0));
}

#[cfg(feature = "strmatch")]
#[test]
fn a_bounded_run_counts_characters_and_not_bytes() {
    use super::run::{Run, Stop};

    for (min, max, h, ahead, back) in [
        (3, 20, "caf\u{e9}", Ok(5), Ok(5)),
        (5, 20, "caf\u{e9}", Err(Stop::Miss(4)), Err(Stop::Miss(4))),
        (4, 4, "caf\u{e9}s", Ok(5), Ok(5)),
        (1, 2, "\u{e9}\u{e9}\u{e9}", Ok(4), Ok(4)),
        (0, 1, "\u{e9}a", Ok(2), Ok(1)),
        (2, 2, "a\u{4e2d}", Err(Stop::Wide), Err(Stop::Wide)),
        (1, 1, "a\u{4e2d}a", Ok(1), Ok(1)),
    ] {
        let run = Run {
            class: ByteClass::new(!0),
            wide: true,
            pairs: Some(Box::new([!0; 16])),
            long: false,
            min,
            max,
        };
        let read = (run.read(h.as_bytes()), run.read_back(h.as_bytes()));
        assert_eq!(read, (ahead, back), "{min}..={max} on {h:?}");
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_cpu_with_a_tier_takes_whole_steps_by_vector() {
    // Every run test passes on the table alone, so this is the one that
    // fails if the dispatcher stops handing whole steps to a tier.
    let class = ByteClass::new(u128::MAX);
    let members = [b'a'; 80];
    let by_vector = super::x86::whole_steps::<true>(&class.low, &members);
    let tier = std::arch::is_x86_feature_detected!("ssse3");
    assert_eq!(by_vector, if tier { 80 } else { 0 });
    // A non-member inside a step stops the steps there.
    let mut broken = members;
    broken[41] = b' ';
    let class = ByteClass::new(!(1 << b' '));
    let stopped = super::x86::whole_steps::<true>(&class.low, &broken);
    assert_eq!(stopped, if tier { 41 } else { 0 });
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[test]
fn an_aarch64_cpu_takes_whole_steps_by_vector() {
    // Every run test passes on the table alone, so this is the one that
    // fails if the run stops handing whole steps to the tier.
    let class = ByteClass::new(u128::MAX);
    let members = [b'a'; 80];
    assert_eq!(super::neon::run_steps::<true>(&class.low, &members), 80);
    let mut broken = members;
    broken[41] = b' ';
    let class = ByteClass::new(!(1 << b' '));
    assert_eq!(super::neon::run_steps::<true>(&class.low, &broken), 41);
}

#[test]
fn every_byte_at_every_place_of_a_step_and_its_tail() {
    let sets = [
        0_u128,
        u128::MAX,
        1 << b'a',
        !(1 << b' '),
        (1 << 0x7F) | 1,
        0x5555_5555_5555_5555_5555_5555_5555_5555,
    ];
    for ascii in sets {
        for len in [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65] {
            // A member everywhere, then each byte value at each place.
            let member = (0..128_u8).find(|&b| ascii >> b & 1 == 1);
            let fill = member.unwrap_or(b'x');
            agrees(ascii, &vec![fill; len]);
            for at in 0..len {
                for byte in 0..=255_u8 {
                    let mut h = vec![fill; len];
                    h[at] = byte;
                    agrees(ascii, &h);
                }
            }
        }
    }
}

#[test]
fn a_class_holds_the_bytes_its_bits_name() {
    let class = ByteClass::new((1 << b'0') | (1 << b'z') | (1 << 0x7F));
    for byte in 0..=255_u8 {
        let want = matches!(byte, b'0' | b'z' | 0x7F);
        assert_eq!(class.has(byte), want, "{byte:#x}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn a_run_is_the_byte_loops_run(
        halves in any::<(u64, u64)>(),
        before in proptest::collection::vec(any::<u8>(), 0..40),
        body in proptest::collection::vec(any::<u8>(), 0..300),
        dense in any::<bool>(),
    ) {
        let ascii = u128::from(halves.0) << 64 | u128::from(halves.1);
        // A dense body is mostly members, so runs cross step ends.
        let member = (0..128_u8).find(|&b| ascii >> b & 1 == 1).unwrap_or(0);
        let body: Vec<u8> = body
            .iter()
            .enumerate()
            .map(|(i, &b)| if dense && i % 37 != 36 { member } else { b })
            .collect();
        agrees(ascii, &body);
        // The same bytes at another offset of a longer buffer.
        let mut longer = before.clone();
        longer.extend_from_slice(&body);
        agrees(ascii, &longer[before.len()..]);
    }
}

mod base64_steps {
    //! Every base64 tier against the table loop and the `base64` crate.

    use base64::alphabet;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    use base64::{DecodeError, Engine};
    use proptest::prelude::*;

    use crate::sub::kernel::kernel::Failure;
    use crate::sub::kernel::kernel::base64::{Alphabet, STANDARD, URL_SAFE, by_table, decode};

    /// The crate's decoder with the kernel's rules: padding optional, no
    /// bits left over.
    fn engine(url_safe: bool) -> GeneralPurpose {
        let config = GeneralPurposeConfig::new()
            .with_encode_padding(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent);
        let alphabet = if url_safe {
            &alphabet::URL_SAFE
        } else {
            &alphabet::STANDARD
        };
        GeneralPurpose::new(alphabet, config)
    }

    fn kernel(url_safe: bool) -> &'static Alphabet {
        if url_safe { &URL_SAFE } else { &STANDARD }
    }

    type Tier = fn(&Alphabet, &[u8], &mut Vec<u8>) -> usize;

    /// Each vector tier this CPU can run, by name.
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only after its feature is detected"
    )]
    fn tiers() -> Vec<(&'static str, Tier)> {
        cfg_select! {
            target_arch = "x86_64" => {
                use crate::sub::kernel::kernel::base64::x86::{avx2, ssse3};
                // SAFETY: `on_this_cpu` keeps a tier only where this CPU has its feature.
                super::on_this_cpu::<Tier>([
                    |a, s, o| unsafe { avx2(a, s, o) },
                    |a, s, o| unsafe { ssse3(a, s, o) },
                ])
            }
            all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
                vec![("neon", crate::sub::kernel::kernel::base64::neon::steps)]
            }
            _ => Vec::new(),
        }
    }

    /// `text` decoded every way this host can: by the dispatcher, by the
    /// table loop alone, and by each vector tier with the table loop after it.
    fn every_way(
        alphabet: &Alphabet,
        text: &[u8],
    ) -> Vec<(&'static str, Result<Vec<u8>, Failure>)> {
        let mut out = Vec::new();
        let dispatch = decode(alphabet, text, false, &mut out, usize::MAX).map(|()| out);
        let mut out = Vec::new();
        let table = by_table(alphabet, text, false, 0, &mut out, usize::MAX).map(|()| out);
        let mut all = vec![("dispatch", dispatch), ("table", table)];
        let padding = text
            .iter()
            .rev()
            .take(2)
            .take_while(|&&b| b == b'=')
            .count();
        let symbols = &text[..text.len() - padding];
        for (name, tier) in tiers() {
            let mut out = Vec::new();
            let taken = tier(alphabet, symbols, &mut out);
            assert!(
                taken <= symbols.len() && taken % 16 == 0,
                "{name} took {taken}"
            );
            assert_eq!(out.len(), taken / 4 * 3, "{name} wrote past what it took");
            let rest = by_table(alphabet, &text[taken..], false, taken, &mut out, usize::MAX);
            all.push((name, rest.map(|()| out)));
        }
        all
    }

    /// Every way agrees with the table loop exactly, and with the crate on
    /// whether `text` decodes and to what.
    fn agrees(url_safe: bool, text: &[u8]) {
        let ways = every_way(kernel(url_safe), text);
        let table = ways[1].1.clone();
        for (name, got) in &ways {
            assert_eq!(got, &table, "{name} on {text:?}");
        }
        let want = engine(url_safe).decode(text);
        assert_eq!(
            table.as_ref().ok(),
            want.as_ref().ok(),
            "the crate on {text:?}: {want:?}"
        );
        if let (Err(DecodeError::InvalidByte(want, _)), Err(Failure::Malformed { offset, .. })) =
            (want, table)
        {
            // The crate reads a lone last symbol before the rest, so it can name that one.
            let last = offset < want && want + 1 == text.len();
            assert!(offset == want || last, "{offset} not {want} on {text:?}");
        }
    }

    /// Padding out of place is named by its first byte, after vector steps too, and
    /// a byte that isn't base64 before the cap is what is wrong with the text.
    #[test]
    fn a_fault_is_named_where_the_crate_names_it() {
        for text in [
            "QUJD=", "Q=", "QQ=A", "QQ===", "QQ==QUJD", "=", "QUI==", "Q===",
        ] {
            agrees(false, text.as_bytes());
            agrees(
                false,
                ["QUJD".repeat(16).as_str(), text].concat().as_bytes(),
            );
        }
        for skip in [false, true] {
            for (text, cap, want) in [
                ("*AAA", 1, Some(0)),
                ("AA===", 1, Some(2)),
                ("AAAA*", 1, None),
            ] {
                let got = decode(&STANDARD, text.as_bytes(), skip, &mut Vec::new(), cap);
                let offset = match got {
                    Err(Failure::Malformed { offset, .. }) => Some(offset),
                    got => {
                        assert_eq!(got, Err(Failure::Limit), "{text}");
                        None
                    }
                };
                assert_eq!(offset, want, "{text} with skip {skip}");
            }
        }
    }

    #[test]
    fn every_symbol_of_each_alphabet_decodes_in_every_lane() {
        // 0, 4, 8 .. 252 encode to every symbol at least once, in each place
        // of a group of four.
        let bytes: Vec<u8> = (0..=255_u8).step_by(4).chain((0..=255_u8).rev()).collect();
        for url_safe in [false, true] {
            let text = engine(url_safe).encode(&bytes);
            let alphabet = if url_safe {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            } else {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            };
            assert!(alphabet.iter().all(|s| text.as_bytes().contains(s)));
            for (name, got) in every_way(kernel(url_safe), text.as_bytes()) {
                assert_eq!(got.as_deref().ok(), Some(bytes.as_slice()), "{name}");
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_cpu_with_a_tier_takes_whole_steps_by_vector() {
        // Every agreement test passes on the table loop alone, so this is the
        // one that fails if the dispatcher stops handing steps to a tier.
        let text = engine(false).encode([7_u8; 96]);
        let mut out = Vec::new();
        let taken =
            crate::sub::kernel::kernel::base64::x86::steps(&STANDARD, text.as_bytes(), &mut out);
        if std::arch::is_x86_feature_detected!("ssse3") {
            assert_eq!(taken, 128);
            assert_eq!(out, [7_u8; 96]);
        } else {
            assert_eq!(taken, 0);
        }
    }

    /// Mostly symbols of the standard alphabet, now and then a byte that
    /// breaks the text, or belongs to the other alphabet.
    fn text() -> impl Strategy<Value = Vec<u8>> {
        let byte = prop_oneof![
            40 => proptest::sample::select(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec()
            ),
            1 => proptest::sample::select(b"=-_ \n*\x80\xff\x00".to_vec()),
        ];
        proptest::collection::vec(byte, 0..300)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(3000))]

        #[test]
        fn encoded_bytes_decode_back(
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
            url_safe in any::<bool>(),
            padded in any::<bool>(),
        ) {
            let mut text = engine(url_safe).encode(&bytes).into_bytes();
            if !padded {
                text.retain(|&b| b != b'=');
            }
            for (name, got) in every_way(kernel(url_safe), &text) {
                prop_assert_eq!(got.as_deref().ok(), Some(bytes.as_slice()), "{}", name);
            }
        }

        #[test]
        fn any_text_agrees_with_the_table_loop_and_the_crate(
            text in text(),
            url_safe in any::<bool>(),
        ) {
            agrees(url_safe, &text);
        }

        #[test]
        fn one_bad_byte_in_long_text_is_found_where_it_is(
            bytes in proptest::collection::vec(any::<u8>(), 48..400),
            at in any::<proptest::sample::Index>(),
            bad in proptest::sample::select(b"=*\x80\xff\n".to_vec()),
        ) {
            let mut text = engine(false).encode(&bytes).into_bytes();
            let at = at.index(text.len() - 2);
            text[at] = bad;
            agrees(false, &text);
            let mut out = Vec::new();
            prop_assert!(decode(&STANDARD, &text, false, &mut out, usize::MAX).is_err());
        }

        #[test]
        fn whitespace_anywhere_is_skipped_when_asked(
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            spaces in proptest::collection::vec(
                (any::<proptest::sample::Index>(), proptest::sample::select(b" \t\r\n\x0c".to_vec())),
                0..20,
            ),
        ) {
            let mut text = engine(false).encode(&bytes).into_bytes();
            for (at, space) in spaces {
                let at = at.index(text.len() + 1);
                text.insert(at, space);
            }
            let mut out = Vec::new();
            prop_assert_eq!(decode(&STANDARD, &text, true, &mut out, usize::MAX), Ok(()));
            prop_assert_eq!(out, bytes);
        }

        #[test]
        fn a_cap_stops_at_its_byte(
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            cap in 0_usize..320,
            skip in any::<bool>(),
        ) {
            let text = engine(false).encode(&bytes);
            let mut out = b"kept".to_vec();
            let got = decode(&STANDARD, text.as_bytes(), skip, &mut out, cap);
            if bytes.len() > cap {
                prop_assert_eq!(got, Err(Failure::Limit));
                prop_assert_eq!(out, b"kept");
            } else {
                prop_assert_eq!(got, Ok(()));
                prop_assert_eq!(&out[4..], bytes.as_slice());
            }
        }
    }
}

mod hex_steps {
    //! Every hex tier against the table loop and a per-pair reference.

    use proptest::prelude::*;

    use crate::sub::kernel::kernel::Failure;
    use crate::sub::kernel::kernel::hex::{by_table, decode};

    type Tier = fn(&[u8], &mut [u8]) -> usize;

    /// Each vector tier this CPU can run, by name.
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only after its feature is detected"
    )]
    fn tiers() -> Vec<(&'static str, Tier)> {
        cfg_select! {
            target_arch = "x86_64" => {
                use crate::sub::kernel::kernel::hex::x86::{avx2, ssse3};
                // SAFETY: `on_this_cpu` keeps a tier only where this CPU has its feature.
                super::on_this_cpu::<Tier>([
                    |t, d| unsafe { avx2(t, d) },
                    |t, d| unsafe { ssse3(t, d) },
                ])
            }
            all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
                vec![("neon", crate::sub::kernel::kernel::hex::neon::steps)]
            }
            _ => Vec::new(),
        }
    }

    /// The bytes, or the offset of the first byte that isn't a digit, read a
    /// pair at a time apart from the kernel. `from_str_radix` takes a leading
    /// `+`, so each byte is checked first.
    fn reference(text: &[u8]) -> Result<Vec<u8>, usize> {
        if !text.len().is_multiple_of(2) {
            return Err(text.len());
        }
        let mut out = Vec::new();
        for (i, pair) in text.chunks(2).enumerate() {
            if let Some(j) = pair.iter().position(|b| !b.is_ascii_hexdigit()) {
                return Err(2 * i + j);
            }
            let pair = std::str::from_utf8(pair).unwrap();
            out.push(u8::from_str_radix(pair, 16).unwrap());
        }
        Ok(out)
    }

    fn agrees(text: &[u8]) {
        let want = reference(text);
        let mut out = Vec::new();
        let got = decode(text, &mut out, usize::MAX).map(|()| out);
        let mut ways = vec![("dispatch", got)];
        if text.len().is_multiple_of(2) {
            for (name, tier) in tiers() {
                let mut out = vec![0; text.len() / 2];
                let taken = tier(text, &mut out);
                assert!(
                    taken <= text.len() && taken % 32 == 0,
                    "{name} took {taken}"
                );
                let rest = by_table(&text[taken..], &mut out[taken / 2..], taken);
                ways.push((name, rest.map(|()| out)));
            }
        }
        for (name, got) in ways {
            match (&want, got) {
                (Ok(bytes), Ok(got)) => assert_eq!(&got, bytes, "{name} on {text:?}"),
                (Err(offset), Err(Failure::Malformed { offset: got, .. })) => {
                    assert_eq!(got, *offset, "{name} on {text:?}");
                }
                (want, got) => panic!("{name} on {text:?}: want {want:?}, got {got:?}"),
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_cpu_with_a_tier_takes_whole_steps_by_vector() {
        let text = b"0123456789abcdefABCDEF".repeat(6);
        let mut out = vec![0; 64];
        let taken = crate::sub::kernel::kernel::hex::x86::steps(&text[..128], &mut out);
        if std::arch::is_x86_feature_detected!("ssse3") {
            assert_eq!(taken, 128);
            assert_eq!(Ok(out), reference(&text[..128]));
        } else {
            assert_eq!(taken, 0);
        }
    }

    /// A byte that isn't a digit before the cap is what is wrong with the text.
    #[test]
    fn a_bad_digit_before_the_cap_is_named() {
        for (text, cap, want) in [
            ("gg00", 1, Some(0)),
            ("0g00", 1, Some(1)),
            ("00gg", 1, None),
        ] {
            let mut out = b"kept".to_vec();
            let got = decode(text.as_bytes(), &mut out, cap);
            let offset = match got {
                Err(Failure::Malformed { offset, .. }) => Some(offset),
                got => {
                    assert_eq!(got, Err(Failure::Limit), "{text}");
                    None
                }
            };
            assert_eq!((offset, out), (want, b"kept".to_vec()), "{text}");
        }
    }

    fn hex_text(bytes: &[u8], upper: bool) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut text, b| {
            let _ = if upper {
                write!(text, "{b:02X}")
            } else {
                write!(text, "{b:02x}")
            };
            text
        })
    }

    fn text() -> impl Strategy<Value = Vec<u8>> {
        let byte = prop_oneof![
            40 => proptest::sample::select(b"0123456789abcdefABCDEF".to_vec()),
            1 => proptest::sample::select(b"gG+ /:@`\x80\xff\x00".to_vec()),
        ];
        proptest::collection::vec(byte, 0..300)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(3000))]

        #[test]
        fn any_text_agrees_with_the_reference(text in text()) {
            agrees(&text);
        }

        #[test]
        fn encoded_bytes_decode_back(
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            upper in any::<bool>(),
        ) {
            let text = hex_text(&bytes, upper);
            agrees(text.as_bytes());
            let mut out = Vec::new();
            prop_assert_eq!(decode(text.as_bytes(), &mut out, bytes.len()), Ok(()));
            prop_assert_eq!(out, bytes);
        }

        #[test]
        fn a_cap_stops_at_its_byte(
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
            cap in 0_usize..220,
        ) {
            let text = hex_text(&bytes, false);
            let mut out = b"kept".to_vec();
            let got = decode(text.as_bytes(), &mut out, cap);
            if bytes.len() > cap {
                prop_assert_eq!(got, Err(Failure::Limit));
                prop_assert_eq!(out, b"kept");
            } else {
                prop_assert_eq!(got, Ok(()));
                prop_assert_eq!(&out[4..], bytes.as_slice());
            }
        }
    }
}

mod word_steps {
    //! The word scan against the byte loop, at every length up to 40 and every
    //! place of a stop byte.

    use proptest::prelude::*;

    use crate::sub::kernel::kernel::word::{equal, low, until};

    /// A class of stop bytes as a caller gives it: what marks a word, the exact
    /// test, and the bytes that pass it.
    struct Case {
        name: &'static str,
        near: fn(u64) -> u64,
        stop: fn(u8) -> bool,
        stops: &'static [u8],
    }

    const CASES: [Case; 3] = [
        Case {
            name: "ascii whitespace",
            near: low,
            stop: |b| b.is_ascii_whitespace(),
            stops: b" \t\n\x0c\r",
        },
        Case {
            name: "space or ]",
            near: |w| low(w) | equal(w, b']'),
            stop: |b| b == b' ' || b == b']',
            stops: b" ]",
        },
        Case {
            name: "equals",
            near: |w| equal(w, b'='),
            stop: |b| b == b'=',
            stops: b"=",
        },
    ];

    fn agrees(case: &Case, h: &[u8]) -> Result<(), TestCaseError> {
        let want = h.iter().position(|&b| (case.stop)(b)).unwrap_or(h.len());
        prop_assert_eq!(
            until(h, case.near, case.stop),
            want,
            "{} on {:?}",
            case.name,
            h
        );
        Ok(())
    }

    #[test]
    fn every_byte_at_every_place_of_a_word_and_its_tail() {
        for case in &CASES {
            for len in 0..=40 {
                for at in 0..len {
                    for byte in 0..=u8::MAX {
                        let mut h = vec![b'x'; len];
                        h[at] = byte;
                        assert!(
                            agrees(case, &h).is_ok(),
                            "{} {byte:#x} at {at} of {len}",
                            case.name
                        );
                    }
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn a_stop_is_the_byte_loops_wherever_it_sits(
            fill in proptest::collection::vec(any::<u8>(), 41),
        ) {
            for case in &CASES {
                // Random bytes as they come, and with none that stops.
                let clear: Vec<u8> = fill
                    .iter()
                    .map(|&b| if (case.stop)(b) { b'x' } else { b })
                    .collect();
                for len in 0..=40 {
                    agrees(case, &fill[..len])?;
                    agrees(case, &clear[..len])?;
                    for at in 0..len {
                        for &stop in case.stops {
                            let mut h = clear[..len].to_vec();
                            h[at] = stop;
                            agrees(case, &h)?;
                            // A second stop after the first changes nothing.
                            if let Some(later) = h.get_mut(at + 1) {
                                *later = stop;
                                agrees(case, &h)?;
                            }
                        }
                    }
                }
            }
        }
    }
}

mod digit_steps {
    //! The digit kernel against `u64`'s parse, at every length to 21, every byte at
    //! every place, and runs of random digits.

    use proptest::prelude::*;

    use crate::sub::kernel::kernel::digits::{self, MAX_DIGITS};

    /// What `read` must answer: a number of 1 to 19 ASCII digits, else none.
    fn want(text: &[u8]) -> Option<u64> {
        if text.is_empty() || text.len() > MAX_DIGITS || !text.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(text).ok()?.parse().ok()
    }

    #[test]
    fn every_byte_at_every_place_of_every_length() {
        for len in 0..=21 {
            let digits_only = vec![b'7'; len];
            assert_eq!(
                digits::read(&digits_only),
                want(&digits_only),
                "{len} sevens"
            );
            for at in 0..len {
                for byte in 0..=u8::MAX {
                    let mut text = digits_only.clone();
                    text[at] = byte;
                    assert_eq!(
                        digits::read(&text),
                        want(&text),
                        "{byte:#x} at {at} of {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_ends_of_the_range() {
        for (text, number) in [
            ("0", 0),
            ("00000000", 0),
            ("99999999", 99_999_999),
            ("0000000000000000000", 0),
            ("9999999999999999999", 9_999_999_999_999_999_999),
            ("18446744073709551615", u64::MAX),
        ] {
            let read = digits::read(text.as_bytes());
            let expect = (text.len() <= MAX_DIGITS).then_some(number);
            assert_eq!(read, expect, "{text}");
        }
    }

    #[test]
    fn a_word_of_digits_is_its_value_and_a_lane_past_nine_is_flagged() {
        for number in [0_u64, 1, 9, 10, 99, 100, 12_345_678, 99_999_999] {
            let text = format!("{number:08}");
            let lanes = u64::from_le_bytes(text.as_bytes().try_into().unwrap()) ^ digits::ZEROS;
            assert_eq!(digits::not_digits(lanes), 0, "{text}");
            assert_eq!(digits::value(lanes), number, "{text}");
        }
        for lane in 0..8 {
            for byte in 0..=u8::MAX {
                let mut text = *b"12345678";
                text[lane] = byte;
                let lanes = u64::from_le_bytes(text) ^ digits::ZEROS;
                assert_eq!(
                    digits::not_digits(lanes) == 0,
                    byte.is_ascii_digit(),
                    "{byte:#x} in lane {lane}"
                );
            }
        }
    }

    proptest! {
        #[test]
        fn a_run_of_digits_is_the_parse_of_it(text in "[0-9]{0,21}") {
            prop_assert_eq!(digits::read(text.as_bytes()), want(text.as_bytes()));
        }

        #[test]
        fn any_bytes_are_the_parse_of_them(text in proptest::collection::vec(any::<u8>(), 0..24)) {
            prop_assert_eq!(digits::read(&text), want(&text));
        }
    }
}

/// The nearest integer is the one with ties to even, and a NaN or a double of 2^63 or more in size is
/// `i64::MIN` on every target, so the size test of each caller refuses it. The portable form is held
/// to the instruction where there is one.
#[cfg(feature = "time")]
#[test]
fn the_nearest_integer_gives_i64_min_for_what_it_cannot_hold() {
    use super::float::{nearest, nearest_portable};

    let held = [
        (0.0, 0),
        (-0.0, 0),
        (0.49, 0),
        (0.5, 0),
        (0.51, 1),
        (1.5, 2),
        (2.5, 2),
        (-0.5, 0),
        (-1.5, -2),
        (-2.5, -2),
        (1_000_000_000_000_000.5, 1_000_000_000_000_000),
        (9_007_199_254_740_991.0, 9_007_199_254_740_991),
        (-9_007_199_254_740_991.0, -9_007_199_254_740_991),
        (4_611_686_018_427_387_904.0, 4_611_686_018_427_387_904),
    ];
    for (x, n) in held {
        assert_eq!(nearest(x), n, "{x}");
        assert_eq!(nearest_portable(x), n, "portable {x}");
    }
    let out = [
        f64::NAN,
        -f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        9_223_372_036_854_775_808.0,
        1e19,
        -1e19,
        f64::MAX,
        f64::MIN,
    ];
    for x in out {
        assert_eq!(nearest(x), i64::MIN, "{x}");
        assert_eq!(nearest_portable(x), i64::MIN, "portable {x}");
    }
}

/// A float is a count of `1 / pow` where it is the decimal of that many places below the size where
/// doubles stop being closer together than the last place, and nothing for any other double.
#[cfg(feature = "time")]
#[test]
fn a_float_is_a_count_of_a_decimal_unit_or_nothing() {
    use super::float::{micros, thousandths, whole};

    let some = [
        (0.0, 0),
        (-0.0, 0),
        (1.5, 1_500_000),
        (-1.5, -1_500_000),
        (1_700_000_000.123_456, 1_700_000_000_123_456),
        (-1_700_000_000.123_456, -1_700_000_000_123_456),
        (1_700_000_000.0, 1_700_000_000_000_000),
        // The product of this double and 1e6 rounds to a count one off, and the neighbour is the count.
        (4_503_599_627.359_999, 4_503_599_627_359_999),
    ];
    for (f, m) in some {
        assert_eq!(micros(f), Some(m), "{f}");
    }
    assert_eq!(
        thousandths(1_700_000_000_123.456),
        Some(1_700_000_000_123_456)
    );
    assert_eq!(thousandths(-1.5), Some(-1_500));
    assert_eq!(whole(9_007_199_254_740_991.0), Some(9_007_199_254_740_991));
    assert_eq!(whole(-5.0), Some(-5));
    let none = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        2_f64.powi(33),
        -(2_f64.powi(33)),
        1e300,
        0.1 + 0.2,
        1_700_000_000.123_456_7,
    ];
    for f in none {
        assert_eq!(micros(f), None, "{f}");
    }
    assert_eq!(thousandths(1.2345), None);
    assert_eq!(thousandths(2_f64.powi(43)), None);
    assert_eq!(whole(0.5), None);
    assert_eq!(whole(2_f64.powi(53)), None);
}

#[cfg(feature = "time")]
mod float_reads_back {
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50_000))]

        /// The double nearest `m / 1e6` is the count `m`, including where the product of the double and
        /// 1e6 passes 2^52 and stops holding halves.
        #[test]
        #[allow(clippy::cast_precision_loss, reason = "the count is below 2^53")]
        fn a_count_of_millionths_reads_back_near_2_pow_52(
            m in prop_oneof![
                (4_503_599_627_000_000_i64..4_503_599_628_000_000),
                (-4_503_599_628_000_000_i64..-4_503_599_627_000_000),
                (8_589_934_000_000_000_i64..8_589_934_592_000_000),
                (-8_589_934_592_000_000_i64 + 1..-8_589_934_000_000_000),
                (-8_589_934_592_000_000_i64 + 1..8_589_934_592_000_000),
            ],
        ) {
            let f = m as f64 / 1e6;
            prop_assert_eq!(crate::sub::kernel::kernel::float::micros(f), Some(m), "{}", f);
        }

        /// The same for thousandths, up to 2^43.
        #[test]
        #[allow(clippy::cast_precision_loss, reason = "the count is below 2^53")]
        fn a_count_of_thousandths_reads_back(
            m in prop_oneof![
                (4_503_599_627_000_000_i64..4_503_599_628_000_000),
                (8_796_093_000_000_000_i64..8_796_093_022_208_000),
                (-8_796_093_022_208_000_i64 + 1..8_796_093_022_208_000),
            ],
        ) {
            let f = m as f64 / 1e3;
            prop_assert_eq!(crate::sub::kernel::kernel::float::thousandths(f), Some(m), "{}", f);
        }
    }
}
