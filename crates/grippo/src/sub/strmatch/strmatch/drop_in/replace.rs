// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/replace.rs
// Purpose:   What a drop-in Regex writes in place of a match
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Users implement `Replacer` and name `NoExpand`, so each haystack has its
//! own of both, as the regex crate's two modules do.

use std::borrow::Cow;

use super::generic::{Captures, Match, Regex};
use super::haystack::Haystack;

/// Bytes past the haystack's length a replaced text starts with, so one that
/// grows a little isn't moved.
const SPARE: usize = 32;

/// The haystack with the matches `found` gives replaced, up to `limit` of
/// them, or all at 0. Borrowed when there are none. `room` is the bytes a
/// replacement is known to add.
fn splice<'h, H: Haystack + ?Sized, M>(
    haystack: &'h H,
    limit: usize,
    room: usize,
    mut found: impl Iterator<Item = M>,
    span: impl Fn(&M) -> Match<&'h H>,
    mut write: impl FnMut(&M, &mut H::Owned),
) -> Cow<'h, H> {
    let Some(mut m) = found.next() else {
        return Cow::Borrowed(haystack);
    };
    let len = haystack.as_ref().len();
    let mut new = H::with_capacity(len + room + SPARE);
    let (mut last, mut left) = (0, limit);
    loop {
        let at = span(&m);
        haystack[last..at.start()].push(&mut new);
        write(&m, &mut new);
        last = at.end();
        // A limit of 0 wraps, and no haystack holds that many matches.
        left = left.wrapping_sub(1);
        if left == 0 {
            break;
        }
        match found.next() {
            Some(next) => m = next,
            None => break,
        }
    }
    haystack[last..len].push(&mut new);
    Cow::Owned(new)
}

/// One haystack's `Replacer`, `NoExpand` and replace calls. The regex crate
/// has two traits of one name, which no generic item can be.
macro_rules! replacer {
    (
        $module:ident, $text:ty, $owned:ty,
        templates: $([$($generic:tt)*] $template:ty,)+
    ) => {
        pub mod $module {
            use std::borrow::Cow;

            use super::{Captures, Haystack, Regex, splice};

            /// What to write in place of a match: a template, whose `$1`,
            /// `$name` and `${name}` are the match's groups, or a function of
            /// the match's `Captures`.
            pub trait Replacer {
                /// Append the replacement for the match in `caps` to `dst`.
                fn replace_append(&mut self, caps: &Captures<&$text>, dst: &mut $owned);

                /// The replacement when it is the same for every match, which
                /// spares the search from finding groups.
                fn no_expansion(&mut self) -> Option<Cow<'_, $text>> {
                    None
                }

                /// This replacer by reference, to use it again after.
                fn by_ref(&mut self) -> ReplacerRef<'_, Self> {
                    ReplacerRef(self)
                }
            }

            $(impl<$($generic)*> Replacer for $template {
                fn replace_append(&mut self, caps: &Captures<&$text>, dst: &mut $owned) {
                    caps.expand(AsRef::<$text>::as_ref(self), dst);
                }

                fn no_expansion(&mut self) -> Option<Cow<'_, $text>> {
                    let text: &$text = (*self).as_ref();
                    let bytes: &[u8] = text.as_ref();
                    memchr::memchr(b'$', bytes).is_none().then_some(Cow::Borrowed(text))
                }
            })+

            impl<F, T> Replacer for F
            where
                F: FnMut(&Captures<&$text>) -> T,
                T: AsRef<$text>,
            {
                fn replace_append(&mut self, caps: &Captures<&$text>, dst: &mut $owned) {
                    self(caps).as_ref().push(dst);
                }
            }

            /// A [`Replacer`] by reference, from [`Replacer::by_ref`].
            #[derive(Debug)]
            pub struct ReplacerRef<'a, R: ?Sized>(&'a mut R);

            impl<R: Replacer + ?Sized> Replacer for ReplacerRef<'_, R> {
                fn replace_append(&mut self, caps: &Captures<&$text>, dst: &mut $owned) {
                    self.0.replace_append(caps, dst);
                }

                fn no_expansion(&mut self) -> Option<Cow<'_, $text>> {
                    self.0.no_expansion()
                }
            }

            /// A replacement written as it stands, `$` and all.
            #[derive(Clone, Debug)]
            pub struct NoExpand<'s>(pub &'s $text);

            impl Replacer for NoExpand<'_> {
                fn replace_append(&mut self, _: &Captures<&$text>, dst: &mut $owned) {
                    self.0.push(dst);
                }

                fn no_expansion(&mut self) -> Option<Cow<'_, $text>> {
                    Some(Cow::Borrowed(self.0))
                }
            }

            impl Regex<$text> {
                /// `haystack` with the first match replaced by `rep`, a
                /// template or a function. Borrowed when there is no match.
                #[inline]
                #[must_use]
                pub fn replace<'h, R: Replacer>(&self, haystack: &'h $text, rep: R) -> Cow<'h, $text> {
                    self.replacen(haystack, 1, rep)
                }

                /// [`Self::replace`] for every match.
                #[inline]
                #[must_use]
                pub fn replace_all<'h, R: Replacer>(
                    &self,
                    haystack: &'h $text,
                    rep: R,
                ) -> Cow<'h, $text> {
                    self.replacen(haystack, 0, rep)
                }

                /// [`Self::replace`] for the first `limit` matches, or for
                /// every match when `limit` is 0.
                #[inline]
                #[must_use]
                pub fn replacen<'h, R: Replacer>(
                    &self,
                    haystack: &'h $text,
                    limit: usize,
                    mut rep: R,
                ) -> Cow<'h, $text> {
                    if let Some(text) = rep.no_expansion() {
                        let found = self.find_iter(haystack);
                        return splice(haystack, limit, text.len(), found, |m| *m, |_, new| text.push(new));
                    }
                    let found = self.captures_iter(haystack);
                    splice(haystack, limit, 0, found, Captures::get_match, |caps, new| {
                        rep.replace_append(caps, new);
                    })
                }
            }
        }
    };
}

replacer! {
    string, str, String,
    templates:
        ['a] &'a str,
        ['a] &'a String,
        [] String,
        ['a] Cow<'a, str>,
        ['a] &'a Cow<'a, str>,
}

replacer! {
    bytes, [u8], Vec<u8>,
    templates:
        ['a, const N: usize] &'a [u8; N],
        [const N: usize] [u8; N],
        ['a] &'a [u8],
        ['a] &'a Vec<u8>,
        [] Vec<u8>,
        ['a] Cow<'a, [u8]>,
        ['a] &'a Cow<'a, [u8]>,
}
