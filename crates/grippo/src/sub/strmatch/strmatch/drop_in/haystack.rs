// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/haystack.rs
// Purpose:   The two kinds of haystack a drop-in type searches
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Public types are bound by these traits. The module is private, so a caller
//! can't name, call or implement them.

use std::fmt::{self, Debug};
use std::ops::{Index, Range};

use regex_automata::Input;
use regex_automata::util::captures::Captures as Slots;
use regex_automata::util::escape::DebugHaystack;

use super::generic::{Regex, RegexSet};

/// What a [`Builder`](super::generic::Builder) builds.
pub trait Buildable {}
impl<H: ?Sized> Buildable for Regex<H> {}
impl<H: ?Sized> Buildable for RegexSet<H> {}

/// What a regex searches: `str` or `[u8]`.
pub trait Haystack: ToOwned + AsRef<[u8]> + Index<Range<usize>, Output = Self> + 'static {
    /// Whether a match has to start and end on a character boundary.
    const UTF8: bool;
    /// What `Match`'s `Debug` calls its text.
    const FIELD: &'static str;

    /// The text as `Debug` prints it.
    fn shown(&self) -> impl Debug;

    fn with_capacity(len: usize) -> Self::Owned;

    fn push(&self, dst: &mut Self::Owned);

    fn extract<const N: usize>(&self, slots: &Slots) -> (&Self, [&Self; N]);

    fn expand(&self, slots: &Slots, replacement: &Self, dst: &mut Self::Owned);

    /// A search from `start` on, with the text before it in view.
    #[inline]
    fn input(&self, start: usize) -> Input<'_> {
        let bytes: &[u8] = self.as_ref();
        Input::new(bytes).span(start..bytes.len())
    }
}

impl Haystack for str {
    const UTF8: bool = true;
    const FIELD: &'static Self = "string";

    fn shown(&self) -> impl Debug {
        self
    }

    #[inline]
    fn with_capacity(len: usize) -> String {
        String::with_capacity(len)
    }

    #[inline]
    fn push(&self, dst: &mut String) {
        dst.push_str(self);
    }

    fn extract<const N: usize>(&self, slots: &Slots) -> (&Self, [&Self; N]) {
        slots.extract(self)
    }

    fn expand(&self, slots: &Slots, replacement: &Self, dst: &mut String) {
        slots.interpolate_string_into(self, replacement, dst);
    }
}

impl Haystack for [u8] {
    const UTF8: bool = false;
    const FIELD: &'static str = "bytes";

    fn shown(&self) -> impl Debug {
        fmt::from_fn(|f| DebugHaystack(self).fmt(f))
    }

    #[inline]
    fn with_capacity(len: usize) -> Vec<u8> {
        Vec::with_capacity(len)
    }

    #[inline]
    fn push(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(self);
    }

    fn extract<const N: usize>(&self, slots: &Slots) -> (&Self, [&Self; N]) {
        slots.extract_bytes(self)
    }

    fn expand(&self, slots: &Slots, replacement: &Self, dst: &mut Vec<u8>) {
        slots.interpolate_bytes_into(self, replacement, dst);
    }
}
