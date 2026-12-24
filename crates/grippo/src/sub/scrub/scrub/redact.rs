// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/redact.rs
// Purpose:   What a found secret is replaced with
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Redaction tokens: `[<RULE>_REDACTED]`, or `[<RULE>_<hex>]` with the first
//! 16 bytes of HMAC-SHA384 over the secret, so one value hashes the same on
//! every host that shares the key.

use std::borrow::Cow;
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::sub::core::hex;

/// The name [`Redaction::Hash`] goes by in parity manifests, the same in
/// every implementation that writes these tokens.
pub const HASH_ALGORITHM: &str = "hmac-sha384-keyed-truncated-to-32-hex";

/// The fewest bytes [`HashKey::new`] takes: 128 bits, too many keys to try.
pub const MIN_HASH_KEY: usize = 16;

/// The key for [`Redaction::Hash`]. Its `Debug` never prints the key, and its
/// bytes are wiped when it drops.
#[derive(Clone)]
pub struct HashKey(Zeroizing<Vec<u8>>);

impl HashKey {
    /// A key from raw bytes. `None` when shorter than [`MIN_HASH_KEY`].
    #[must_use]
    pub fn new(key: impl Into<Vec<u8>>) -> Option<Self> {
        let key: Vec<u8> = key.into();
        (key.len() >= MIN_HASH_KEY).then(|| Self(Zeroizing::new(key)))
    }

    /// A key from raw bytes of any length but none. `None` when empty.
    ///
    /// A key shorter than [`MIN_HASH_KEY`] can be found by trying every key
    /// against one token, and with it a hashed value of few possibilities,
    /// such as a card number or a short id, is recovered by trying every
    /// value. Take it only to match tokens an older short key wrote.
    #[must_use]
    pub fn new_short(key: impl Into<Vec<u8>>) -> Option<Self> {
        let key: Vec<u8> = key.into();
        (!key.is_empty()).then(|| Self(Zeroizing::new(key)))
    }
}

impl fmt::Debug for HashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashKey({} bytes)", self.0.len())
    }
}

/// What a found secret becomes.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum Redaction {
    /// `[<RULE>_REDACTED]`.
    #[default]
    Mask,
    /// `[<RULE>_<32 hex>]`: keyed HMAC-SHA384 over the secret.
    Hash(HashKey),
    /// Count it and leave the bytes as they are.
    Observe,
}

/// A [`Redaction`] ready to write tokens.
#[derive(Clone)]
pub(super) enum Redactor {
    Mask,
    Hash(Box<Hmac<Sha384>>),
    Observe,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mask => "Mask",
            Self::Hash(_) => "Hash",
            Self::Observe => "Observe",
        })
    }
}

impl From<&Redaction> for Redactor {
    fn from(r: &Redaction) -> Self {
        match r {
            Redaction::Mask => Self::Mask,
            // HMAC takes a key of any length, so this never falls back.
            Redaction::Hash(key) => <Hmac<Sha384> as KeyInit>::new_from_slice(&key.0)
                .map_or(Self::Mask, |mac| Self::Hash(Box::new(mac))),
            Redaction::Observe => Self::Observe,
        }
    }
}

/// Whether `inner`, the bytes between a token's brackets, is `<STEM>_REDACTED`
/// or `<STEM>_<32 lowercase hex>` with a rule id upper-cased as its stem.
fn is_token_inner(inner: &[u8]) -> bool {
    let Some(cut) = memchr::memrchr(b'_', inner) else {
        return false;
    };
    let (stem, suffix) = (&inner[..cut], &inner[cut + 1..]);
    let hex = suffix.len() == 32
        && suffix
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    !stem.is_empty()
        && stem
            .iter()
            .all(|&b| b > b' ' && !b.is_ascii_lowercase() && !matches!(b, b'[' | b']'))
        && (hex || suffix == b"REDACTED")
}

/// Whether `value` is a token a scrub wrote, `[<STEM>_REDACTED]` or
/// `[<STEM>_<32 hex>]`.
pub(super) fn is_token(value: &[u8]) -> bool {
    value
        .strip_prefix(b"[")
        .and_then(|v| v.strip_suffix(b"]"))
        .is_some_and(is_token_inner)
}

/// Stands for a token in a name [`untokened`] reads: a letter with no case, which
/// no name holds.
const TOKEN: char = '\u{a78f}';

/// `name` with each token a scrub wrote in it as the word [`TOKEN`], so a
/// name reads as no more of a credential once a secret in it is masked.
pub(super) fn untokened(name: Cow<'_, str>) -> Cow<'_, str> {
    let (mut out, mut copied, mut from) = (String::new(), 0, 0);
    while let Some(close) = memchr::memchr(b']', &name.as_bytes()[from..]) {
        let end = from + close + 1;
        if let Some(open) = memchr::memrchr(b'[', &name.as_bytes()[from..end])
            && is_token(&name.as_bytes()[from + open..end])
        {
            out.push_str(&name[copied..from + open]);
            out.extend(['_', TOKEN, '_']);
            copied = end;
        }
        from = end;
    }
    if copied == 0 {
        return name;
    }
    out.push_str(&name[copied..]);
    Cow::Owned(out)
}

impl Redactor {
    pub const fn observes(&self) -> bool {
        matches!(self, Self::Observe)
    }

    /// Whether a token depends on the secret it replaces.
    pub const fn hashes(&self) -> bool {
        matches!(self, Self::Hash(_))
    }

    /// The part of a token after `<RULE>_`: `REDACTED`, or 32 hex digits.
    fn suffix(&self, secret: &[u8]) -> [u8; 32] {
        match self {
            Self::Hash(mac) => {
                let mut mac = (**mac).clone();
                mac.update(secret);
                let mut digits = [0; 32];
                let (pairs, _) = digits.as_chunks_mut::<2>();
                for (pair, &b) in pairs.iter_mut().zip(&mac.finalize().into_bytes()[..16]) {
                    *pair = hex::lower(b);
                }
                digits
            }
            Self::Mask | Self::Observe => {
                let mut mask = [0; 32];
                mask[..8].copy_from_slice(b"REDACTED");
                mask
            }
        }
    }

    /// The token for `secret`, found by the rule whose stem is `token`, in
    /// the pieces `push` takes in order, each UTF-8.
    fn emit(&self, token: &str, secret: &[u8], mut push: impl FnMut(&[u8])) {
        let suffix = self.suffix(secret);
        let len = suffix.iter().position(|&b| b == 0).unwrap_or(suffix.len());
        for piece in [&b"["[..], token.as_bytes(), b"_", &suffix[..len], b"]"] {
            push(piece);
        }
    }

    /// Append the token for `secret`, found by the rule whose stem is `token`.
    pub fn write(&self, out: &mut Vec<u8>, token: &str, secret: &[u8]) {
        self.emit(token, secret, |piece| out.extend_from_slice(piece));
    }

    /// As [`Redactor::write`], into a string.
    pub fn write_str(&self, out: &mut String, token: &str, secret: &[u8]) {
        self.emit(token, secret, |piece| {
            out.push_str(std::str::from_utf8(piece).unwrap_or_default());
        });
    }
}
