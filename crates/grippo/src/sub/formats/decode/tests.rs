// Project:   grippo
// File:      crates/grippo/src/sub/formats/decode/tests.rs
// Purpose:   Tests for the decoding layers: each codec, chains, layered records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::{Codec, Decoder, stock};
use crate::sub::parser::parse::{DECODE_MAX_BYTES, ParseError, Parser};

/// What a decode should give.
#[derive(Debug)]
enum Want {
    Bytes(Vec<u8>),
    Malformed,
    Limit,
}

fn check(name: &str, decoder: &Decoder, input: &[u8], want: &Want) {
    let mut out = b"kept".to_vec();
    let got = decoder.decode(input, &mut out);
    match (want, got) {
        (Want::Bytes(bytes), Ok(())) => assert_eq!(&out[4..], bytes, "{name}"),
        (Want::Malformed, Err(ParseError::Malformed { .. }))
        | (
            Want::Limit,
            Err(ParseError::Limit {
                what: "decoded bytes",
            }),
        ) => {
            assert_eq!(out, b"kept", "{name}: a failed decode leaves out as it was");
        }
        (want, got) => panic!("{name}: want {want:?}, got {got:?}"),
    }
}

/// A plain payload, compressible as a log is.
fn plain(len: usize) -> Vec<u8> {
    br#"{"host":"web-07","level":"info","msg":"order 81723 paid"}"#
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// The rows every codec shares: whole, empty, cut short, over the cap and at
/// it, and bytes that aren't the format. `encode` turns plain bytes into the
/// codec's, `empty` is what decoding no bytes gives, and `cut` what decoding
/// the first half of the encoded bytes gives.
fn table(
    codec: Codec,
    encode: impl Fn(&[u8]) -> Vec<u8>,
    empty: &Want,
    cut: impl Fn(&[u8]) -> Want,
) {
    let name = codec.name();
    let decoder = Decoder::new(codec);
    let whole = plain(5000);
    let encoded = encode(&whole);
    let half = &encoded[..encoded.len() / 2];
    let rows: Vec<(&str, Decoder, Vec<u8>, Want)> = vec![
        (
            "whole",
            decoder.clone(),
            encoded.clone(),
            Want::Bytes(whole.clone()),
        ),
        ("empty", decoder.clone(), Vec::new(), clone(empty)),
        ("cut short", decoder.clone(), half.to_vec(), cut(half)),
        (
            "one byte over the cap",
            decoder.clone().with_max_bytes(whole.len() - 1),
            encoded.clone(),
            Want::Limit,
        ),
        (
            "at the cap",
            decoder.clone().with_max_bytes(whole.len()),
            encoded.clone(),
            Want::Bytes(whole),
        ),
        (
            "not the format",
            decoder,
            b"\x00\x01 not this codec's ~~~".to_vec(),
            Want::Malformed,
        ),
    ];
    for (row, decoder, input, want) in &rows {
        check(&format!("{name} {row}"), decoder, input, want);
    }
}

fn clone(want: &Want) -> Want {
    match want {
        Want::Bytes(bytes) => Want::Bytes(bytes.clone()),
        Want::Malformed => Want::Malformed,
        Want::Limit => Want::Limit,
    }
}

#[test]
fn every_stock_decoder_decodes_writes_no_field_and_has_a_valid_name() {
    for decoder in stock() {
        assert!(
            crate::sub::parser::parse::valid_parser_name(decoder.name()),
            "{}",
            decoder.name()
        );
        assert!(decoder.decodes());
        assert_eq!(decoder.max_bytes(), DECODE_MAX_BYTES);
    }
    assert_eq!(DECODE_MAX_BYTES, 16 << 20);
}

/// Each stock decoder builds again from its name, a code page's label from
/// its instance, and the name's format picks the codec a key has to belong
/// to, whatever its value.
#[test]
fn a_decoder_builds_from_its_name_and_config() {
    use super::{DecoderConfig, DecoderConfigError};
    use serde_json::json;

    let config = |value: serde_json::Value| -> DecoderConfig {
        serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{value}: {e}"))
    };
    for decoder in stock() {
        let built = Decoder::from_config(decoder.name(), &config(json!({}))).unwrap();
        assert_eq!(
            (built.codec(), built.name(), built.max_bytes()),
            (decoder.codec(), decoder.name(), decoder.max_bytes())
        );
    }
    let capped = |name: &str| {
        Decoder::from_config(name, &config(json!({ "max_bytes": 10 })))
            .map(|d| (d.codec().name(), d.name().to_owned(), d.max_bytes()))
    };
    let want = if cfg!(feature = "decode-gzip") {
        Ok(("gzip", "gzip:big".to_owned(), 10))
    } else {
        Err(DecoderConfigError::Name("gzip:big".to_owned()))
    };
    assert_eq!(capped("gzip:big"), want);
    #[cfg(feature = "decode-text")]
    for name in ["charset:windows-1252", "charset:shift_jis"] {
        assert_eq!(capped(name), Ok(("charset", name.to_owned(), 10)), "{name}");
        let label = name.split_once(':').map(|(_, label)| label);
        let page = Decoder::from_config(name, &config(json!({}))).map(|d| d.codec());
        assert_eq!(
            page,
            Ok(Codec::Text(
                crate::sub::text::charset::Charset::for_label(label.unwrap_or_default()).unwrap()
            )),
            "{name}"
        );
    }

    let refused = [
        ("nope", json!({}), "Name"),
        ("gzip:a b", json!({}), "Name"),
        #[cfg(all(feature = "decode-base64", feature = "decode-hex"))]
        ("hex", json!({ "skip_whitespace": true }), "NotFor"),
        #[cfg(all(feature = "decode-base64", feature = "decode-hex"))]
        ("hex", json!({ "skip_whitespace": false }), "NotFor"),
        #[cfg(feature = "decode-text")]
        ("charset", json!({ "max_bytes": 10 }), "Charset"),
        #[cfg(feature = "decode-text")]
        ("charset:x", json!({ "charset": "no-such-page" }), "Charset"),
        #[cfg(feature = "decode-text")]
        ("charset:no-such-page", json!({}), "Charset"),
        #[cfg(all(feature = "decode-text", feature = "decode-base64"))]
        ("base64", json!({ "charset": "utf-8" }), "NotFor"),
        #[cfg(feature = "decode-rsyslog")]
        ("rsyslog", json!({ "prefix": "\u{e9}" }), "Prefix"),
        #[cfg(all(feature = "decode-rsyslog", feature = "decode-hex"))]
        ("hex", json!({ "escaped": "controls_and_high" }), "NotFor"),
        #[cfg(all(feature = "decode-rsyslog", feature = "decode-hex"))]
        ("hex", json!({ "escaped": "controls" }), "NotFor"),
        #[cfg(all(feature = "decode-rsyslog", feature = "decode-hex"))]
        ("hex", json!({ "prefix": "#" }), "NotFor"),
        #[cfg(all(feature = "decode-rsyslog", feature = "decode-text"))]
        ("utf8", json!({ "escaped": "controls" }), "NotFor"),
    ];
    for (name, settings, want) in refused {
        let got = Decoder::from_config(name, &config(settings)).map(|d| d.name().to_owned());
        assert!(
            format!("{got:?}").starts_with(&format!("Err({want}")),
            "{name}: {got:?}"
        );
    }
    assert!(serde_json::from_value::<DecoderConfig>(json!({ "nope": 1 })).is_err());
}

#[cfg(feature = "decode-base64")]
mod base64_rows {
    use base64::Engine;
    use base64::alphabet;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

    use super::{Codec, Decoder, Want, check, plain, table};

    const INDIFFERENT: GeneralPurposeConfig =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    const STANDARD_INDIFFERENT: GeneralPurpose =
        GeneralPurpose::new(&alphabet::STANDARD, INDIFFERENT);
    const URL_SAFE_INDIFFERENT: GeneralPurpose =
        GeneralPurpose::new(&alphabet::URL_SAFE, INDIFFERENT);

    /// What the `base64` crate makes of `text`.
    fn by_crate(engine: &GeneralPurpose, text: &[u8]) -> Want {
        engine.decode(text).map_or(Want::Malformed, Want::Bytes)
    }

    const STANDARD_CODEC: Codec = Codec::Base64 {
        url_safe: false,
        skip_whitespace: false,
    };

    #[test]
    fn base64_reads_its_table() {
        table(
            STANDARD_CODEC,
            |b| STANDARD.encode(b).into_bytes(),
            &Want::Bytes(Vec::new()),
            |half| by_crate(&STANDARD_INDIFFERENT, half),
        );
        table(
            Codec::Base64 {
                url_safe: true,
                skip_whitespace: false,
            },
            |b| URL_SAFE_NO_PAD.encode(b).into_bytes(),
            &Want::Bytes(Vec::new()),
            |half| by_crate(&URL_SAFE_INDIFFERENT, half),
        );
    }

    #[test]
    fn base64_takes_or_refuses_each_short_form() {
        let decoder = Decoder::new(STANDARD_CODEC);
        let rows: &[(&str, Option<&[u8]>)] = &[
            ("QUJD", Some(b"ABC")),
            ("QUI=", Some(b"AB")),
            ("QUI", Some(b"AB")),
            ("QQ==", Some(b"A")),
            ("QQ=", Some(b"A")),
            ("QQ", Some(b"A")),
            ("", Some(b"")),
            ("Q", None),
            ("QQ===", None),
            ("QUJD=", None),
            ("QR==", None),
            ("QUJ=", None),
            ("QQ==QQ==", None),
            ("QU JD", None),
            ("QUJD\n", None),
            ("-_-_", None),
            ("=", None),
        ];
        for (text, want) in rows {
            let want = want.map_or(Want::Malformed, |b| Want::Bytes(b.to_vec()));
            check(text, &decoder, text.as_bytes(), &want);
        }
    }

    #[test]
    fn whitespace_is_refused_unless_the_layer_skips_it() {
        let text = STANDARD.encode(plain(300));
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(76)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect();
        let wrapped = lines.join("\r\n") + "\n";
        let strict = Decoder::new(STANDARD_CODEC);
        let lenient = Decoder::new(Codec::Base64 {
            url_safe: false,
            skip_whitespace: true,
        });
        check(
            "strict, wrapped",
            &strict,
            wrapped.as_bytes(),
            &Want::Malformed,
        );
        check(
            "skip, wrapped",
            &lenient,
            wrapped.as_bytes(),
            &Want::Bytes(plain(300)),
        );
        check(
            "skip, spaced padding",
            &lenient,
            b" QQ = = ",
            &Want::Bytes(b"A".to_vec()),
        );
        check(
            "skip, only spaces",
            &lenient,
            b" \t\n",
            &Want::Bytes(Vec::new()),
        );
        check("skip, bad byte", &lenient, b"QU*D", &Want::Malformed);
        check(
            "skip, over the cap",
            &lenient.with_max_bytes(299),
            wrapped.as_bytes(),
            &Want::Limit,
        );
    }

    #[test]
    fn an_error_names_the_byte_it_found() {
        let decoder = Decoder::new(STANDARD_CODEC);
        let mut text = STANDARD.encode(plain(600)).into_bytes();
        text[517] = b'*';
        let err = decoder.decode(&text, &mut Vec::new()).unwrap_err();
        assert!(
            matches!(
                err,
                crate::sub::parser::parse::ParseError::Malformed { offset: 517, .. }
            ),
            "{err:?}"
        );
    }
}

#[cfg(feature = "decode-hex")]
#[test]
fn hex_reads_its_table() {
    let hex = |b: &[u8]| -> Vec<u8> {
        b.iter()
            .flat_map(|b| format!("{b:02X}").into_bytes())
            .collect()
    };
    table(Codec::Hex, hex, &Want::Bytes(Vec::new()), |_| {
        Want::Bytes(plain(2500))
    });
    let decoder = Decoder::new(Codec::Hex);
    let rows: &[(&str, Want)] = &[
        ("00ff7Fa0", Want::Bytes(vec![0x00, 0xFF, 0x7F, 0xA0])),
        ("0", Want::Malformed),
        ("0g", Want::Malformed),
        ("0x00", Want::Malformed),
        (" 00", Want::Malformed),
    ];
    for (text, want) in rows {
        check(text, &decoder, text.as_bytes(), want);
    }
    let err = decoder.decode(
        b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeZf",
        &mut Vec::new(),
    );
    assert!(
        matches!(err, Err(ParseError::Malformed { offset: 62, .. })),
        "{err:?}"
    );
}

#[cfg(any(feature = "decode-gzip", feature = "decode-zlib"))]
mod flate_rows {
    use std::io::Write;

    use super::{Codec, Want, table};

    #[cfg(feature = "decode-gzip")]
    pub(super) fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[cfg(feature = "decode-gzip")]
    #[test]
    fn gzip_reads_its_table_and_members_back_to_back() {
        table(Codec::Gzip, gzip, &Want::Malformed, |_| Want::Malformed);
        let mut two = gzip(b"first ");
        two.extend(gzip(b"second"));
        super::check(
            "two members",
            &super::Decoder::new(Codec::Gzip),
            &two,
            &Want::Bytes(b"first second".to_vec()),
        );
    }

    #[cfg(feature = "decode-zlib")]
    #[test]
    fn zlib_reads_its_table() {
        let zlib = |bytes: &[u8]| {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        };
        table(Codec::Zlib, zlib, &Want::Malformed, |_| Want::Malformed);
    }
}

#[cfg(feature = "decode-zstd")]
#[test]
fn zstd_reads_its_table_and_frames_back_to_back() {
    let zstd = |bytes: &[u8]| zstd::encode_all(bytes, 3).unwrap();
    table(Codec::Zstd, zstd, &Want::Malformed, |_| Want::Malformed);
    let mut two = zstd(b"first ");
    two.extend(zstd(b"second"));
    check(
        "two frames",
        &Decoder::new(Codec::Zstd),
        &two,
        &Want::Bytes(b"first second".to_vec()),
    );
    // The greatest cap a config can set bounds the window at zstd's 2 GiB.
    check(
        "the greatest cap",
        &Decoder::new(Codec::Zstd).with_max_bytes(usize::MAX),
        &two,
        &Want::Bytes(b"first second".to_vec()),
    );
    // A frame whose window is larger than the cap allows is refused before
    // its window is allocated.
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
    encoder.window_log(20).unwrap();
    encoder.long_distance_matching(true).unwrap();
    std::io::Write::write_all(&mut encoder, &plain(1 << 20)).unwrap();
    let wide = encoder.finish().unwrap();
    check(
        "a window past the cap",
        &Decoder::new(Codec::Zstd).with_max_bytes(1 << 12),
        &wide,
        &Want::Malformed,
    );
}

#[cfg(feature = "decode-snappy")]
#[test]
fn snappy_reads_its_table_framed_and_raw() {
    let framed = |bytes: &[u8]| {
        let mut encoder = snap::write::FrameEncoder::new(Vec::new());
        std::io::Write::write_all(&mut encoder, bytes).unwrap();
        encoder.into_inner().unwrap()
    };
    table(Codec::Snappy, framed, &Want::Malformed, |_| Want::Malformed);
    let raw = |bytes: &[u8]| snap::raw::Encoder::new().compress_vec(bytes).unwrap();
    table(Codec::SnappyRaw, raw, &Want::Malformed, |_| Want::Malformed);
}

/// A zlib stream and a raw snappy block have no marker, so their signatures
/// ask the format's own header: every real stream and block passes, and text,
/// other formats and a header with one thing wrong don't.
#[cfg(any(feature = "decode-zlib", feature = "decode-snappy"))]
#[test]
fn a_signature_with_no_marker_claims_only_what_opens_as_its_format() {
    let texts: [&[u8]; 9] = [
        b"",
        b"x",
        b"{\"host\":\"web-07\",\"level\":\"info\"}",
        b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed",
        b"2026-11-26T00:22:33Z stdout F hello",
        b"a bcdefghijklmnop",
        b"x ",
        b"CEF:0|a|b|1|2|n|3|",
        b"\x00\x01 not this codec's ~~~",
    ];
    let sizes = [0_usize, 1, 59, 60, 61, 255, 256, 5000, 70_000];
    #[cfg(feature = "decode-zlib")]
    {
        use std::io::Write;

        let signature = Decoder::new(Codec::Zlib);
        let signature = signature.signature();
        for level in 0..=9 {
            for size in sizes {
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(level));
                encoder.write_all(&plain(size)).unwrap();
                let stream = encoder.finish().unwrap();
                assert!(signature.may_match(&stream), "level {level}, {size} bytes");
            }
        }
        for text in texts {
            assert!(!signature.may_match(text), "{text:?}");
        }
        // Each rule of the header, with the rest of it right.
        let rows: [(&[u8], bool); 8] = [
            (&[0x78, 0x9c, 0x03], true),
            (&[0x78, 0x9d, 0x03], false),
            (&[0x79, 0x9c, 0x03], false),
            (&[0x88, 0x1c, 0x03], false),
            (&[0x78, 0xbb, 0x03], false),
            (&[0x78, 0x9c, 0x07], false),
            (&[0x78, 0x9c], false),
            (&[0x08, 0x1d, 0x03], true),
        ];
        for (span, want) in rows {
            assert_eq!(signature.may_match(span), want, "{span:?}");
        }
    }
    #[cfg(feature = "decode-snappy")]
    {
        let signature = Decoder::new(Codec::SnappyRaw);
        let signature = signature.signature();
        let mut inputs: Vec<Vec<u8>> = sizes.iter().map(|&n| plain(n)).collect();
        inputs.push(
            (0..70_000_u32)
                .map(|n| u8::try_from(n.wrapping_mul(2_654_435_761) >> 24).unwrap())
                .collect(),
        );
        inputs.push(b"abcabcabcabcabcabcabcabcabcabc".to_vec());
        for input in inputs {
            let block = snap::raw::Encoder::new().compress_vec(&input).unwrap();
            assert!(signature.may_match(&block), "{} bytes", input.len());
        }
        for text in texts {
            assert!(!signature.may_match(text), "{text:?}");
        }
        // Each rule of a block, with the rest of it right: the length, a
        // literal that fits, a copy that reaches back no further than it can.
        let rows: [(&[u8], bool); 12] = [
            (&[0], true),
            (&[3, 8, b'a', b'b', b'c'], true),
            (&[3, 8, b'a', b'b'], false),
            (&[3, 8, b'a', b'b', b'c', b'd'], false),
            (&[4, 0, b'a', 0x01, 1], false),
            (&[5, 0, b'a', 0x01, 1], true),
            (&[5, 0, b'a', 0x01, 0], false),
            (&[5, 0x01, 1], false),
            (&[0x80], false),
            (&[0xff, 0xff, 0xff, 0xff, 0xff], false),
            (&[0xff, 0xff, 0xff, 0xff, 0x1f, 0], false),
            (&[2, 0x08, b'a', b'b', 0x01], false),
        ];
        for (span, want) in rows {
            assert_eq!(signature.may_match(span), want, "{span:?}");
        }
    }
}

/// The raw snappy signature does a bounded amount of work however long the
/// block is, and leaves a block that declares more than the cap to the
/// decoder's limit error.
#[cfg(feature = "decode-snappy")]
#[test]
fn the_raw_snappy_signature_is_bounded_and_reads_the_cap() {
    let signature = |decoder: &Decoder| decoder.signature().clone();
    let default = Decoder::new(Codec::SnappyRaw);
    // A block of far more elements than the signature walks.
    let text: Vec<u8> = (0..3000)
        .flat_map(|n| format!("record {n} status ok\n").into_bytes())
        .collect();
    let block = snap::raw::Encoder::new().compress_vec(&text).unwrap();
    assert!(signature(&default).may_match(&block));
    let mut out = Vec::new();
    default.decode(&block, &mut out).unwrap();
    assert_eq!(out, text);
    // The same block with a bad tail: the walk stops before the tail, the
    // decoder doesn't.
    let mut broken = block.clone();
    broken.extend_from_slice(&[0, b'z']);
    assert!(signature(&default).may_match(&broken));
    assert!(default.decode(&broken, &mut Vec::new()).is_err());
    // A short block with a bad tail is ruled out.
    assert!(!signature(&default).may_match(&[3, 8, b'a', b'b', b'c', 0, b'z']));
    // A block that declares 16 MiB and a byte, the default cap and one: the
    // signature accepts it from its length and the decoder says why it won't.
    let over = [0x81, 0x80, 0x80, 0x08, 0, b'a'];
    assert!(signature(&default).may_match(&over));
    let mut out = Vec::new();
    let got = default.decode(&over, &mut out);
    assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
    assert_eq!(out, b"");
    // The cap is the decoder's own: a lower one accepts what the default rules
    // out, and a higher one doesn't take a block the default accepts.
    let bad = [100, 0, b'a'];
    assert!(!signature(&default).may_match(&bad));
    let small = Decoder::new(Codec::SnappyRaw).with_max_bytes(10);
    assert!(signature(&small).may_match(&bad));
    let got = small.decode(&bad, &mut Vec::new());
    assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
    let big = Decoder::new(Codec::SnappyRaw).with_max_bytes(usize::MAX);
    assert!(!signature(&big).may_match(&over));
}

/// A signature never rules out a span its decoder decodes: every cut of a zlib
/// stream and a raw snappy block, the empty span included, either decodes and
/// is claimed, or fails to decode. A zlib stream cut anywhere before the end
/// of its checksum fails.
#[cfg(any(feature = "decode-zlib", feature = "decode-snappy"))]
#[test]
#[allow(
    clippy::vec_init_then_push,
    reason = "each push sits behind its own feature"
)]
fn a_signature_never_rules_out_what_its_decoder_decodes() {
    // Each stream, and whether every cut short of its end must fail.
    let mut streams: Vec<(Codec, Vec<u8>, bool)> = Vec::new();
    #[cfg(feature = "decode-zlib")]
    for level in [0, 6] {
        use std::io::Write;

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(level));
        encoder.write_all(&plain(300)).unwrap();
        streams.push((Codec::Zlib, encoder.finish().unwrap(), true));
    }
    #[cfg(feature = "decode-snappy")]
    streams.push((
        Codec::SnappyRaw,
        snap::raw::Encoder::new().compress_vec(&plain(300)).unwrap(),
        false,
    ));
    let mut whole = 0;
    for (codec, stream, ends) in streams {
        let decoder = Decoder::new(codec);
        for cut in 0..=stream.len() {
            let span = &stream[..cut];
            let got = decoder.decode(span, &mut Vec::new());
            let claimed = decoder.signature().may_match(span);
            assert!(
                got.is_err() || claimed,
                "{} decodes {cut} of {} bytes, its signature rules them out",
                codec.name(),
                stream.len()
            );
            if ends && cut < stream.len() {
                assert!(
                    matches!(got, Err(ParseError::Malformed { .. })),
                    "{}, {cut} of {} bytes: {got:?}",
                    codec.name(),
                    stream.len()
                );
            }
            whole += usize::from(got.is_ok());
        }
    }
    assert!(whole > 0, "no whole stream decoded");
}

#[cfg(feature = "decode-gzip")]
#[test]
fn a_decoder_with_magic_leaves_other_input_alone() {
    use crate::sub::parser::parse::{Decoded, Fields, Parsed};

    let decoder = Decoder::new(Codec::Gzip);
    let stream = flate_rows::gzip(b"x");
    let mut out = Fields::new();
    let other = decoder.parse(b"{\"a\":1}", &mut out).ok();
    assert_eq!(other, Some(Parsed::NoMatch));
    assert!(decoder.signature().may_match(&stream));
    assert!(!decoder.signature().may_match(b"{\"a\":1}"));
    let got = decoder.parse(&stream, &mut out).unwrap();
    assert_eq!(got, Parsed::Decoded(Decoded::new(b"x".to_vec())));
    assert_eq!(out.len(), 0);
}

#[cfg(all(
    feature = "decode-base64",
    feature = "decode-gzip",
    feature = "format-ndjson"
))]
mod chains {
    use std::sync::Arc;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    use super::flate_rows::gzip;
    use super::{Codec, Decoder};
    use crate::sub::formats::format;
    use crate::sub::parser::parse::{Fields, Parsers};
    use crate::sub::plan::plan::{ParsePlan, ParseStatus};

    fn registry() -> Parsers {
        let mut registry = Parsers::new();
        format::register_stock(&mut registry).unwrap();
        registry
            .register(Arc::new(
                Decoder::new(Codec::Base64 {
                    url_safe: false,
                    skip_whitespace: true,
                })
                .named("base64:wrapped"),
            ))
            .unwrap();
        registry
    }

    fn texts(out: &Fields<'_>) -> Vec<(String, String)> {
        out.iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8(v.bytes.to_vec()).unwrap()))
            .collect()
    }

    fn record(payload: &str) -> String {
        format!(r#"{{"src":"s3","payload":"{payload}"}}"#)
    }

    #[test]
    fn a_chain_decodes_base64_then_gzip_then_reads_the_json() {
        let inner = br#"{"user":"kay","n":7}"#;
        let line = record(&STANDARD.encode(gzip(inner)));
        let rows: &[(&str, &str, ParseStatus, usize, &[(&str, &str)])] = &[
            (
                r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
                &line,
                ParseStatus::Parsed,
                4,
                &[("ndjson.user", "kay"), ("ndjson.n", "7")],
            ),
            (
                r#"ndjson > field("payload"):base64 > auto*"#,
                &line,
                ParseStatus::Parsed,
                4,
                &[("ndjson.user", "kay"), ("ndjson.n", "7")],
            ),
            (
                r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
                &record("not*base64"),
                ParseStatus::Fallback,
                1,
                &[],
            ),
            (
                r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
                &record(&STANDARD.encode(b"plain text, not gzip")),
                ParseStatus::Fallback,
                2,
                &[],
            ),
            (
                r#"ndjson > field("payload"):base64:wrapped > gzip > ndjson"#,
                &record(&{
                    let text = STANDARD.encode(gzip(inner));
                    let (a, b) = text.split_at(10);
                    format!("{a}\\n{b}")
                }),
                ParseStatus::Parsed,
                4,
                &[("ndjson.user", "kay"), ("ndjson.n", "7")],
            ),
        ];
        let registry = registry();
        for (chain, line, status, layers, want) in rows {
            let plan = ParsePlan::from_chain(chain, &registry).unwrap();
            let mut out = Fields::new();
            let outcome = plan.parse(line.as_bytes(), &mut out);
            assert_eq!(
                (outcome.status(), outcome.layers()),
                (*status, *layers),
                "{chain} {line}"
            );
            let got = texts(&out);
            for (name, value) in *want {
                assert!(
                    got.contains(&((*name).to_owned(), (*value).to_owned())),
                    "{chain}: {name} in {got:?}"
                );
            }
            assert!(
                got.contains(&("src".to_owned(), "s3".to_owned())),
                "{chain}"
            );
        }
    }

    /// A named zlib hop, which its signature gates, gives what decoding the
    /// same bytes directly gives: a whole stream parses, and an empty span, a
    /// header alone and a stream short of its checksum fall back.
    #[cfg(feature = "decode-zlib")]
    #[test]
    fn a_gated_zlib_hop_answers_as_its_decoder_does() {
        use std::io::Write;

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(br#"{"user":"kay"}"#).unwrap();
        let stream = encoder.finish().unwrap();
        let spans: [(&str, &[u8]); 5] = [
            ("whole", &stream),
            ("empty", b""),
            ("one byte", &stream[..1]),
            ("the header", &stream[..2]),
            ("short of its checksum", &stream[..stream.len() - 4]),
        ];
        let plan = ParsePlan::from_chain(
            r#"ndjson > field("payload"):base64 > zlib > ndjson"#,
            &registry(),
        )
        .unwrap();
        let decoder = Decoder::new(Codec::Zlib);
        for (name, span) in spans {
            let direct = decoder.decode(span, &mut Vec::new());
            let line = record(&STANDARD.encode(span));
            let mut out = Fields::new();
            let outcome = plan.parse(line.as_bytes(), &mut out);
            assert_eq!(direct.is_ok(), name == "whole", "{name}: {direct:?}");
            let want = if direct.is_ok() {
                (ParseStatus::Parsed, 4)
            } else {
                (ParseStatus::Fallback, 2)
            };
            assert_eq!((outcome.status(), outcome.layers()), want, "{name}");
        }
    }

    #[test]
    fn decoded_bytes_get_their_own_budget() {
        // About 400 KiB of JSON that gzips to a few KiB: far past the budget
        // the line alone earns, 32 times its length or 64 KiB.
        let padding = "x".repeat(400 << 10);
        let inner = format!(r#"{{"user":"kay","pad":"{padding}"}}"#);
        let line = record(&STANDARD.encode(gzip(inner.as_bytes())));
        assert!(
            inner.len() > (32 * line.len()).max(64 << 10),
            "{}",
            line.len()
        );
        let plan = ParsePlan::from_chain(
            r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
            &registry(),
        )
        .unwrap();
        let mut out = Fields::new();
        let outcome = plan.parse(line.as_bytes(), &mut out);
        assert_eq!(
            (outcome.status(), outcome.layers()),
            (ParseStatus::Parsed, 4)
        );
        assert_eq!(
            out.get("ndjson.pad").map(|v| v.bytes.len()),
            Some(400 << 10)
        );
    }

    #[test]
    fn a_decode_over_its_cap_falls_back() {
        let mut registry = registry();
        registry
            .register(Arc::new(Decoder::new(Codec::Gzip).with_max_bytes(8)))
            .unwrap();
        let line = record(&STANDARD.encode(gzip(br#"{"user":"kay"}"#)));
        let plan = ParsePlan::from_chain(
            r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
            &registry,
        )
        .unwrap();
        let mut out = Fields::new();
        let outcome = plan.parse(line.as_bytes(), &mut out);
        assert_eq!(outcome.status(), ParseStatus::Fallback);
        assert!(
            matches!(
                outcome.error(),
                Some(crate::sub::parser::parse::ParseError::Limit {
                    what: "decoded bytes"
                })
            ),
            "{:?}",
            outcome.error()
        );
    }
}

#[cfg(all(
    feature = "decode-base64",
    feature = "decode-gzip",
    feature = "format-ndjson",
    feature = "record"
))]
mod layered {
    use std::borrow::Cow;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    use super::flate_rows::gzip;
    use crate::sub::core::Value;
    use crate::sub::formats::format;
    use crate::sub::parser::parse::Parsers;

    use crate::sub::record::record::{Kind, LayerCache, LayerPlan, Miss, Record, Walk};

    const CHAIN: &str = r#"ndjson > field("payload"):base64 > gzip > ndjson"#;

    fn line() -> String {
        let inner = br#"{"user":"kay","tags":{"team":"ui"}}"#;
        format!(
            r#"{{"src":"s3","payload":"{}"}}"#,
            STANDARD.encode(gzip(inner))
        )
    }

    fn registry() -> Parsers {
        let mut registry = Parsers::new();
        format::register_stock(&mut registry).unwrap();
        registry
    }

    #[test]
    fn a_decoded_body_sits_at_the_decoders_place_with_no_key() {
        let layers = LayerPlan::from_chain(CHAIN, &registry()).unwrap();
        let line = line();
        let cache = LayerCache::new();
        let layered = layers.open(line.as_bytes(), &cache).unwrap();
        let rows: &[(&[&str], Result<&str, Miss>)] = &[
            (&["payload", "user"], Ok("kay")),
            (&["payload", "tags", "team"], Ok("ui")),
            (&["src"], Ok("s3")),
            (
                &["payload", "gzip", "ndjson", "user"],
                Err(Miss::MissingField),
            ),
            (&["payload", "nope"], Err(Miss::MissingField)),
        ];
        for (path, want) in rows {
            let got = layered.find(path).and_then(|at| layered.value(at));
            match (want, got) {
                (Ok(text), Ok(Value::Str(got))) => assert_eq!(got, *text, "{path:?}"),
                (Err(miss), Err(got)) => assert_eq!(got, *miss, "{path:?}"),
                (want, got) => panic!("{path:?}: want {want:?}, got {got:?}"),
            }
        }
        // The decoded body is a map, a layer's whole record, with no value.
        let body = layered.find(&["payload"]).unwrap();
        assert_eq!(layered.kind(body), Ok(Kind::Map));
        assert_eq!(layered.value(body), Err(Miss::Refused));
    }

    #[test]
    fn a_walk_puts_the_decoded_values_under_the_field() {
        let layers = LayerPlan::from_chain(CHAIN, &registry()).unwrap();
        let line = line();
        let cache = LayerCache::new();
        let layered = layers.open(line.as_bytes(), &cache).unwrap();
        let mut stack: Vec<String> = Vec::new();
        let mut paths = Vec::new();
        layered
            .walk(|node| {
                stack.truncate(node.depth);
                stack.push(node.key.map_or_else(String::new, Cow::into_owned));
                paths.push(stack.join("."));
            })
            .unwrap();
        assert_eq!(
            paths,
            [
                "src",
                "payload",
                "payload.user",
                "payload.tags",
                "payload.tags.team"
            ],
        );
    }

    #[test]
    fn a_record_that_is_all_gzip_reads_from_its_root() {
        let layers = LayerPlan::from_chain("gzip > ndjson", &registry()).unwrap();
        let record = gzip(br#"{"user":"kay"}"#);
        let cache = LayerCache::new();
        let layered = layers.open(&record, &cache).unwrap();
        let got = layered.find(&["user"]).and_then(|at| layered.value(at));
        assert!(
            matches!(got, Ok(Value::Str(ref t)) if t == "kay"),
            "{got:?}"
        );
    }

    #[test]
    fn a_payload_that_doesnt_decode_reads_as_its_text() {
        let layers = LayerPlan::from_chain(CHAIN, &registry()).unwrap();
        let line = r#"{"payload":"not*base64"}"#;
        let cache = LayerCache::new();
        let layered = layers.open(line.as_bytes(), &cache).unwrap();
        let got = layered.find(&["payload"]).and_then(|at| layered.value(at));
        assert!(
            matches!(got, Ok(Value::Str(ref t)) if t == "not*base64"),
            "{got:?}"
        );
    }

    #[test]
    fn a_write_back_through_a_decoder_is_refused() {
        let layers = LayerPlan::from_chain(CHAIN, &registry()).unwrap();
        let line = line();
        let cache = LayerCache::new();
        let layered = layers.open(line.as_bytes(), &cache).unwrap();
        let at = layered.find(&["payload", "user"]).unwrap();
        let mut out = b"kept".to_vec();
        assert_eq!(
            layered.splice(&[(at, "ray")], &mut out),
            Err(Miss::Malformed)
        );
        assert_eq!(out, b"kept");
    }
}
