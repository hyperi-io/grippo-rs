// Project:   grippo
// File:      crates/grippo/src/sub/formats/decode/mod.rs
// Purpose:   Decoding layers: base64, hex, compression, UTF-16, code pages and rsyslog escapes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Parsers that decode their input and hand on the bytes, so a chain reads
//! `field("payload"):base64 > gzip > ndjson`.
//!
//! A [`Decoder`] writes no field. It returns [`Parsed::Decoded`], and the next
//! hop reads those bytes. Each one stops at its cap, [`DECODE_MAX_BYTES`]
//! unless built with another, and an input that would decode past it is
//! [`ParseError::Limit`] with nothing held past the cap.
//!
//! base64 and hex are grippo's own, with vector steps in the kernel module.
//! gzip and zlib run on flate2 with the zlib-rs backend, zstd on the C
//! libzstd, snappy on snap, and text in UTF-16 or a code page on `encoding_rs`.
//! The rsyslog layer puts back the control characters rsyslog escaped. Each
//! sits behind its own `decode-*` feature, off by default. `auto` finds gzip,
//! zstd and framed snappy by their magic bytes. The rest run only when named.
//! A zlib stream and a raw snappy block have no marker, so their signatures
//! ask the format's header instead, and rule out a span that doesn't open as
//! one.

use serde::{Deserialize, Serialize};

use crate::sub::core::Brief;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{DECODE_MAX_BYTES, Decoded, FieldSink, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

#[cfg(feature = "decode-text")]
use crate::sub::text::charset::{Charset, OnMalformed, Transcoder};
#[cfg(any(feature = "decode-zlib", feature = "decode-snappy"))]
mod header;
#[cfg(feature = "decode-rsyslog")]
mod rsyslog;
#[cfg(feature = "decode-rsyslog")]
pub use rsyslog::Escaped;

#[cfg(any(
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy"
))]
use std::io::Read;

/// What a decoder reads.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// Base64 text, RFC 4648. Padding is optional and bits left over in the
    /// last symbol must be zero.
    #[cfg(feature = "decode-base64")]
    Base64 {
        /// The `-` and `_` alphabet in place of `+` and `/`.
        url_safe: bool,
        /// Pass over ASCII whitespace, as in line-wrapped text. It decodes
        /// a byte at a time, where text with none goes 16 to 64 symbols a step.
        skip_whitespace: bool,
    },
    /// Hex digits, upper or lower case, two to a byte.
    #[cfg(feature = "decode-hex")]
    Hex,
    /// A gzip stream, RFC 1952. Members back to back decode as one.
    #[cfg(feature = "decode-gzip")]
    Gzip,
    /// A zlib stream, RFC 1950.
    #[cfg(feature = "decode-zlib")]
    Zlib,
    /// zstd frames, RFC 8878. Frames back to back decode as one.
    #[cfg(feature = "decode-zstd")]
    Zstd,
    /// The snappy framing format, opening with its stream identifier.
    #[cfg(feature = "decode-snappy")]
    Snappy,
    /// One raw snappy block, with no framing.
    #[cfg(feature = "decode-snappy")]
    SnappyRaw,
    /// Text in a [`Charset`], read to UTF-8. A byte order mark that names the
    /// charset is dropped, and bytes that don't decode become U+FFFD, so
    /// text with a lone UTF-16 surrogate still decodes around it. Nothing
    /// here is `Malformed`.
    #[cfg(feature = "decode-text")]
    Text(Charset),
    /// The control characters rsyslog escaped on receive, put back. Where
    /// the escape was a literal in the original text it reads as the
    /// control character, as rsyslog's own output can't tell them apart.
    #[cfg(feature = "decode-rsyslog")]
    Rsyslog {
        /// rsyslog's `parser.controlCharacterEscapePrefix`: `#` unless set
        /// otherwise.
        prefix: u8,
        /// Which escapes to read back.
        escaped: Escaped,
    },
}

/// The name a decoder of `charset` is registered under: `utf8`, `utf16le`
/// and `utf16be`, else `charset`, which [`Decoder::new`] extends with the
/// charset's name, `charset:windows-1252`.
#[cfg(feature = "decode-text")]
fn text_name(charset: Charset) -> &'static str {
    if charset == Charset::UTF_8 {
        "utf8"
    } else if charset == Charset::UTF_16LE {
        "utf16le"
    } else if charset == Charset::UTF_16BE {
        "utf16be"
    } else {
        "charset"
    }
}

impl Codec {
    /// The name the stock decoder is registered under. A code page with no
    /// stock name is `charset` here, and `charset:` and its lower-case label
    /// on the [`Decoder`].
    #[must_use]
    #[allow(
        clippy::missing_const_for_fn,
        reason = "a charset's name reads from a table at run time"
    )]
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "decode-text")]
            Self::Text(charset) => text_name(charset),
            #[cfg(feature = "decode-rsyslog")]
            Self::Rsyslog { .. } => "rsyslog",
            #[cfg(feature = "decode-base64")]
            Self::Base64 {
                url_safe: false, ..
            } => "base64",
            #[cfg(feature = "decode-base64")]
            Self::Base64 { url_safe: true, .. } => "base64url",
            #[cfg(feature = "decode-hex")]
            Self::Hex => "hex",
            #[cfg(feature = "decode-gzip")]
            Self::Gzip => "gzip",
            #[cfg(feature = "decode-zlib")]
            Self::Zlib => "zlib",
            #[cfg(feature = "decode-zstd")]
            Self::Zstd => "zstd",
            #[cfg(feature = "decode-snappy")]
            Self::Snappy => "snappy",
            #[cfg(feature = "decode-snappy")]
            Self::SnappyRaw => "snappy_raw",
        }
    }

    /// Why an input didn't decode, for a codec that can't say where.
    const fn broken(self) -> &'static str {
        match self {
            #[cfg(feature = "decode-base64")]
            Self::Base64 { .. } => "not base64",
            #[cfg(feature = "decode-hex")]
            Self::Hex => "not hex",
            #[cfg(feature = "decode-gzip")]
            Self::Gzip => "not a whole gzip stream",
            #[cfg(feature = "decode-zlib")]
            Self::Zlib => "not a whole zlib stream",
            #[cfg(feature = "decode-zstd")]
            Self::Zstd => "not whole zstd frames, or a window over the cap",
            #[cfg(feature = "decode-snappy")]
            Self::Snappy => "not a whole snappy stream",
            #[cfg(feature = "decode-snappy")]
            Self::SnappyRaw => "not a whole snappy block",
            #[cfg(feature = "decode-text")]
            Self::Text(_) => "not text this charset reads",
            #[cfg(feature = "decode-rsyslog")]
            Self::Rsyslog { .. } => "not text rsyslog wrote",
        }
    }

    /// The bytes every input opens with, for a format that has them.
    const fn magic(self) -> Option<&'static [u8]> {
        match self {
            #[cfg(feature = "decode-gzip")]
            Self::Gzip => Some(b"\x1f\x8b\x08"),
            #[cfg(feature = "decode-zstd")]
            Self::Zstd => Some(b"\x28\xb5\x2f\xfd"),
            #[cfg(feature = "decode-snappy")]
            Self::Snappy => Some(b"\xff\x06\x00\x00sNaPpY"),
            #[allow(unreachable_patterns, reason = "every arm may be compiled out")]
            _ => None,
        }
    }
}

/// A decoder's settings, as a chain's `settings` holds them. The name picks
/// the codec, and a key for another codec is refused, even at its default:
///
/// ```yaml
/// base64:wrapped: { skip_whitespace: true, max_bytes: 1048576 }
/// charset:latin1: { max_bytes: 65536 }
/// rsyslog:raw: { prefix: '\', escaped: controls_and_high }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct DecoderConfig {
    /// The most bytes one input decodes to, at least 1. Default
    /// [`DECODE_MAX_BYTES`].
    pub max_bytes: usize,
    /// `base64` and `base64url`: pass over ASCII whitespace, as in
    /// line-wrapped text. Off when unset.
    #[cfg(feature = "decode-base64")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_whitespace: Option<bool>,
    /// `charset`: the label of the code page, such as `windows-1252`. Unset,
    /// it is the name's instance, so `charset:latin1` reads Latin-1.
    #[cfg(feature = "decode-text")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charset: Option<String>,
    /// `rsyslog`: its escape prefix, one ASCII character. `#` when unset.
    #[cfg(feature = "decode-rsyslog")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<char>,
    /// `rsyslog`: which escapes are read back. `controls` when unset.
    #[cfg(feature = "decode-rsyslog")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escaped: Option<Escaped>,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self {
            max_bytes: DECODE_MAX_BYTES,
            #[cfg(feature = "decode-base64")]
            skip_whitespace: None,
            #[cfg(feature = "decode-text")]
            charset: None,
            #[cfg(feature = "decode-rsyslog")]
            prefix: None,
            #[cfg(feature = "decode-rsyslog")]
            escaped: None,
        }
    }
}

/// Why a [`DecoderConfig`] didn't build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecoderConfigError {
    /// The name's format isn't a decoder this build has.
    #[error("parser name {:?} is not a decoder this build has", Brief(.0))]
    Name(String),
    /// A key set for a decoder it doesn't apply to.
    #[error("`{key}` doesn't apply to {:?}", Brief(.name))]
    NotFor {
        /// The key.
        key: &'static str,
        /// The decoder's name.
        name: String,
    },
    /// `charset` with no label or instance, or a label no code page has.
    #[error("charset label {:?} names no code page", Brief(.0))]
    Charset(String),
    /// An rsyslog prefix that isn't one ASCII character.
    #[error("rsyslog prefix {0:?} is not one ASCII character")]
    Prefix(char),
    /// A `max_bytes` of 0, at which every input is over the cap.
    #[error("max_bytes must be at least 1")]
    MaxBytes,
}

/// The signature of `codec`'s decoder with `max_bytes` as its cap.
///
/// A zlib stream and a raw snappy block have no marker to scan for, so `auto`
/// never picks them. Their signatures still rule out a span whose header
/// isn't theirs, and the snappy one reads the cap to leave a block that
/// declares more to the decoder's limit error.
#[cfg_attr(
    not(feature = "decode-snappy"),
    allow(unused_variables, reason = "only the snappy signature reads the cap")
)]
fn signature_for(codec: Codec, max_bytes: usize) -> Signature {
    let builder = Signature::builder();
    #[allow(unreachable_patterns, reason = "every arm may be compiled out")]
    let builder = match codec {
        #[cfg(feature = "decode-zlib")]
        Codec::Zlib => builder.checked(header::zlib, 0),
        #[cfg(feature = "decode-snappy")]
        Codec::SnappyRaw => builder.checked(header::snappy_block, max_bytes),
        _ => match codec.magic() {
            Some(magic) => builder.anchored([magic]),
            None => builder,
        },
    };
    builder
        .build()
        .unwrap_or_else(|_| unreachable!("invariant: a fixed signature builds"))
}

/// A decoding layer, registered under its codec's name unless renamed.
#[derive(Debug, Clone)]
pub struct Decoder {
    codec: Codec,
    name: String,
    max_bytes: usize,
    signature: Signature,
}

impl Decoder {
    /// A decoder for `codec`, named as [`Codec::name`] says, with the cap
    /// [`DECODE_MAX_BYTES`].
    ///
    /// # Panics
    ///
    /// Never: a signature of fixed literals, or of none, always builds.
    #[must_use]
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
            name: registered_name(codec),
            max_bytes: DECODE_MAX_BYTES,
            signature: signature_for(codec, DECODE_MAX_BYTES),
        }
    }

    /// The decoder `config` describes, named `name`, such as `gzip:big`. The
    /// name's format picks the codec.
    ///
    /// # Errors
    ///
    /// [`DecoderConfigError`] for a name of no decoder this build has, a key
    /// for another codec, or a charset or prefix that can't be read.
    pub fn from_config(name: &str, config: &DecoderConfig) -> Result<Self, DecoderConfigError> {
        let format = crate::sub::parser::parse::format_of(name);
        if !crate::sub::parser::parse::valid_parser_name(name) {
            return Err(DecoderConfigError::Name(name.to_owned()));
        }
        if config.max_bytes == 0 {
            return Err(DecoderConfigError::MaxBytes);
        }
        let codec = match format {
            #[cfg(feature = "decode-base64")]
            "base64" | "base64url" => Codec::Base64 {
                url_safe: format == "base64url",
                skip_whitespace: config.skip_whitespace.unwrap_or(false),
            },
            #[cfg(feature = "decode-hex")]
            "hex" => Codec::Hex,
            #[cfg(feature = "decode-gzip")]
            "gzip" => Codec::Gzip,
            #[cfg(feature = "decode-zlib")]
            "zlib" => Codec::Zlib,
            #[cfg(feature = "decode-zstd")]
            "zstd" => Codec::Zstd,
            #[cfg(feature = "decode-snappy")]
            "snappy" => Codec::Snappy,
            #[cfg(feature = "decode-snappy")]
            "snappy_raw" => Codec::SnappyRaw,
            #[cfg(feature = "decode-text")]
            "utf8" => Codec::Text(Charset::UTF_8),
            #[cfg(feature = "decode-text")]
            "utf16le" => Codec::Text(Charset::UTF_16LE),
            #[cfg(feature = "decode-text")]
            "utf16be" => Codec::Text(Charset::UTF_16BE),
            #[cfg(feature = "decode-text")]
            "charset" => {
                let instance = name.split_once(':').map(|(_, instance)| instance);
                let label = config.charset.as_deref().or(instance).unwrap_or_default();
                let charset = Charset::for_label(label)
                    .ok_or_else(|| DecoderConfigError::Charset(label.to_owned()))?;
                Codec::Text(charset)
            }
            #[cfg(feature = "decode-rsyslog")]
            "rsyslog" => {
                let prefix = config.prefix.unwrap_or('#');
                Codec::Rsyslog {
                    prefix: u8::try_from(prefix)
                        .ok()
                        .filter(u8::is_ascii)
                        .ok_or(DecoderConfigError::Prefix(prefix))?,
                    escaped: config.escaped.unwrap_or_default(),
                }
            }
            _ => return Err(DecoderConfigError::Name(name.to_owned())),
        };
        // Each codec key, and whether it is given for a codec that doesn't read it.
        let stray: &[(&'static str, bool)] = &[
            #[cfg(feature = "decode-base64")]
            (
                "skip_whitespace",
                config.skip_whitespace.is_some() && !matches!(format, "base64" | "base64url"),
            ),
            #[cfg(feature = "decode-text")]
            ("charset", config.charset.is_some() && format != "charset"),
            #[cfg(feature = "decode-rsyslog")]
            ("prefix", config.prefix.is_some() && format != "rsyslog"),
            #[cfg(feature = "decode-rsyslog")]
            ("escaped", config.escaped.is_some() && format != "rsyslog"),
        ];
        if let Some(&(key, _)) = stray.iter().find(|(_, set)| *set) {
            return Err(DecoderConfigError::NotFor {
                key,
                name: name.to_owned(),
            });
        }
        Ok(Self::new(codec)
            .named(name)
            .with_max_bytes(config.max_bytes))
    }

    /// The same decoder under `name`, such as `base64:wrapped`, to register
    /// beside the stock one.
    #[must_use]
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// The same decoder with `max_bytes` as its cap.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self.signature = signature_for(self.codec, max_bytes);
        self
    }

    /// What it reads.
    #[must_use]
    pub const fn codec(&self) -> Codec {
        self.codec
    }

    /// The most bytes it writes for one input.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Appends `input` decoded to `out`, which is left as it was on an error.
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] when `input` isn't this codec's, and
    /// [`ParseError::Limit`] when it decodes to more than the cap.
    pub fn decode(&self, input: &[u8], out: &mut Vec<u8>) -> Result<(), ParseError> {
        let cap = self.max_bytes;
        if let Some(magic) = self.codec.magic()
            && !input.starts_with(magic)
        {
            return Err(malformed(self.codec));
        }
        match self.codec {
            #[cfg(feature = "decode-base64")]
            Codec::Base64 {
                url_safe,
                skip_whitespace,
            } => {
                use crate::sub::kernel::kernel::base64::{STANDARD, URL_SAFE, decode};
                let alphabet = if url_safe { &URL_SAFE } else { &STANDARD };
                decode(alphabet, input, skip_whitespace, out, cap).map_err(kernel_failure)
            }
            #[cfg(feature = "decode-hex")]
            Codec::Hex => {
                use crate::sub::kernel::kernel::hex::decode;
                decode(input, out, cap).map_err(kernel_failure)
            }
            #[cfg(feature = "decode-gzip")]
            Codec::Gzip => read_capped(
                flate2::bufread::MultiGzDecoder::new(input),
                input.len(),
                out,
                cap,
                self.codec,
            ),
            #[cfg(feature = "decode-zlib")]
            Codec::Zlib => {
                // The decoder stops at the end of the first stream, so bytes
                // left after it fail here.
                let start = out.len();
                let mut reader = flate2::bufread::ZlibDecoder::new(input);
                read_capped(&mut reader, input.len(), out, cap, self.codec)?;
                if usize::try_from(reader.total_in()).ok() != Some(input.len()) {
                    out.truncate(start);
                    return Err(malformed(self.codec));
                }
                Ok(())
            }
            #[cfg(feature = "decode-zstd")]
            Codec::Zstd => {
                let mut reader = zstd::stream::read::Decoder::with_buffer(input)
                    .map_err(|_| malformed(self.codec))?;
                reader
                    .window_log_max(window_log(cap))
                    .map_err(|_| malformed(self.codec))?;
                read_capped(reader, input.len(), out, cap, self.codec)
            }
            #[cfg(feature = "decode-snappy")]
            Codec::Snappy => read_capped(
                snap::read::FrameDecoder::new(input),
                input.len(),
                out,
                cap,
                self.codec,
            ),
            #[cfg(feature = "decode-snappy")]
            Codec::SnappyRaw => {
                let len = snap::raw::decompress_len(input).map_err(|_| malformed(self.codec))?;
                if len > cap {
                    return Err(limit());
                }
                // A snappy element writes at most 64 bytes for 3, so a length past
                // 22 times the block is a header no block of this size can fill.
                if len > input.len().saturating_mul(22) {
                    return Err(malformed(self.codec));
                }
                let start = out.len();
                out.resize(start + len, 0);
                let wrote = snap::raw::Decoder::new().decompress(input, &mut out[start..]);
                out.truncate(start + wrote.as_ref().map_or(0, |n| *n));
                wrote.map(|_| ()).map_err(|_| malformed(self.codec))
            }
            #[cfg(feature = "decode-text")]
            Codec::Text(charset) => decode_text(charset, input, out, cap, self.codec),
            #[cfg(feature = "decode-rsyslog")]
            Codec::Rsyslog { prefix, escaped } => {
                if rsyslog::decode(prefix, escaped, input, out, cap) {
                    Ok(())
                } else {
                    Err(limit())
                }
            }
        }
    }
}

/// The name `codec`'s decoder is registered under.
fn registered_name(codec: Codec) -> String {
    #[cfg(feature = "decode-text")]
    if let Codec::Text(charset) = codec
        && codec.name() == "charset"
    {
        return format!("charset:{}", charset.name().to_ascii_lowercase());
    }
    codec.name().to_owned()
}

/// Input bytes a text decode takes a step, so the cap is checked after at most
/// three times that in output.
#[cfg(feature = "decode-text")]
const TEXT_STEP: usize = 8192;

/// `input` read in `charset` and appended to `out`, with U+FFFD for what
/// doesn't decode.
#[cfg(feature = "decode-text")]
fn decode_text(
    charset: Charset,
    input: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
    codec: Codec,
) -> Result<(), ParseError> {
    let start = out.len();
    let mut transcoder = Transcoder::new(charset, OnMalformed::Replace);
    let mut steps = input.chunks(TEXT_STEP);
    let mut next = steps.next();
    loop {
        let step = next.unwrap_or_default();
        next = steps.next();
        let last = next.is_none();
        if transcoder.push(step, last, out).is_err() {
            out.truncate(start);
            return Err(malformed(codec));
        }
        if out.len() - start > cap {
            out.truncate(start);
            return Err(limit());
        }
        if last {
            return Ok(());
        }
    }
}

const fn limit() -> ParseError {
    ParseError::Limit {
        what: "decoded bytes",
    }
}

/// A base64 or hex decode's failure as the parse error it is. A failure a
/// later release adds is read as malformed.
#[cfg(any(feature = "decode-base64", feature = "decode-hex"))]
const fn kernel_failure(failure: crate::sub::kernel::kernel::Failure) -> ParseError {
    match failure {
        crate::sub::kernel::kernel::Failure::Limit => limit(),
        crate::sub::kernel::kernel::Failure::Malformed { offset, reason } => {
            ParseError::Malformed { offset, reason }
        }
    }
}

const fn malformed(codec: Codec) -> ParseError {
    ParseError::Malformed {
        offset: 0,
        reason: codec.broken(),
    }
}

/// zstd's window bound for `cap`: the power of two at or above it, from
/// zstd's least window of 1 KiB to its greatest of 2 GiB.
#[cfg(feature = "decode-zstd")]
fn window_log(cap: usize) -> u32 {
    cap.min(1 << 31)
        .next_power_of_two()
        .trailing_zeros()
        .clamp(10, 31)
}

/// The first room a stream decoder gets, as a multiple of its input.
#[cfg(any(
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy"
))]
const FIRST_ROOM_PER_INPUT_BYTE: usize = 4;

/// Reads `reader` to its end onto `out`, growing `out` by doubling, never
/// past `cap` bytes and one more to see an overrun.
#[cfg(any(
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy"
))]
fn read_capped(
    mut reader: impl Read,
    input_len: usize,
    out: &mut Vec<u8>,
    cap: usize,
    codec: Codec,
) -> Result<(), ParseError> {
    let start = out.len();
    let end = start.saturating_add(cap).saturating_add(1);
    let mut len = start;
    loop {
        if len == out.len() {
            let room = (len - start)
                .max(input_len.saturating_mul(FIRST_ROOM_PER_INPUT_BYTE))
                .max(4096);
            let grown = len.saturating_add(room).min(end);
            if grown == len {
                break;
            }
            out.reserve_exact(grown - len);
            out.resize(grown, 0);
        }
        match reader.read(&mut out[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(_) => {
                out.truncate(start);
                return Err(malformed(codec));
            }
        }
    }
    out.truncate(len);
    if len - start > cap {
        out.truncate(start);
        return Err(limit());
    }
    Ok(())
}

impl Parser for Decoder {
    fn name(&self) -> &str {
        &self.name
    }

    /// The codec, name and cap of a decoder [`stock`] builds.
    fn is_stock(&self) -> bool {
        stock()
            .iter()
            .any(|d| d.codec == self.codec && d.name == self.name && d.max_bytes == self.max_bytes)
    }

    fn tier(&self) -> Tier {
        Tier::Fixed
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn decodes(&self) -> bool {
        true
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let _ = out;
        if self.codec.magic().is_some_and(|m| !input.starts_with(m)) {
            return Ok(Parsed::NoMatch);
        }
        let mut bytes = Vec::new();
        self.decode(input, &mut bytes)?;
        Ok(Parsed::Decoded(Decoded::new(bytes)))
    }
}

/// A stock decoder for every codec this build enables.
#[must_use]
#[allow(
    unused_mut,
    clippy::vec_init_then_push,
    reason = "each push sits behind its own feature"
)]
pub fn stock() -> Vec<Decoder> {
    let mut all = Vec::new();
    #[cfg(feature = "decode-base64")]
    {
        all.push(Decoder::new(Codec::Base64 {
            url_safe: false,
            skip_whitespace: false,
        }));
        all.push(Decoder::new(Codec::Base64 {
            url_safe: true,
            skip_whitespace: false,
        }));
    }
    #[cfg(feature = "decode-hex")]
    all.push(Decoder::new(Codec::Hex));
    #[cfg(feature = "decode-gzip")]
    all.push(Decoder::new(Codec::Gzip));
    #[cfg(feature = "decode-zlib")]
    all.push(Decoder::new(Codec::Zlib));
    #[cfg(feature = "decode-zstd")]
    all.push(Decoder::new(Codec::Zstd));
    #[cfg(feature = "decode-snappy")]
    {
        all.push(Decoder::new(Codec::Snappy));
        all.push(Decoder::new(Codec::SnappyRaw));
    }
    #[cfg(feature = "decode-text")]
    {
        for charset in [Charset::UTF_8, Charset::UTF_16LE, Charset::UTF_16BE] {
            all.push(Decoder::new(Codec::Text(charset)));
        }
        if let Some(charset) = Charset::for_label("windows-1252") {
            all.push(Decoder::new(Codec::Text(charset)));
        }
    }
    #[cfg(feature = "decode-rsyslog")]
    all.push(Decoder::new(Codec::Rsyslog {
        prefix: b'#',
        escaped: Escaped::Controls,
    }));
    all
}

// Clippy reads a bare `cfg(test)` as test code, so the feature gates sit apart.
#[cfg(test)]
#[cfg(any(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy"
))]
mod tests;

#[cfg(test)]
#[cfg(any(feature = "decode-text", feature = "decode-rsyslog"))]
mod text_tests;
