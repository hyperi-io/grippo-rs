// Project:   grippo
// File:      crates/grippo/src/sub/text/vars.rs
// Purpose:   `$NAME` and `${NAME}` replaced by their values
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `$NAME` and `${NAME}` as Python's `string.Template` reads them, and any other name in braces,
//! such as `${1}` or `${AWS::Region}`, which it doesn't read.

use std::borrow::Cow;
use std::ops::Range;

use crate::sub::kernel::kernel::ByteClass;

/// ASCII letters, digits and `_`.
static WORD: ByteClass = ByteClass::alnum_and(b"_");

/// Bytes at the start of `bytes` that are a plain code name, 0 where none starts there.
fn name_len(bytes: &[u8]) -> usize {
    if bytes.first().is_some_and(u8::is_ascii_digit) {
        return 0;
    }
    WORD.run_by_table(bytes)
}

/// `text` with each `$NAME` and `${NAME}` replaced by what `value` gives for the name, and each
/// `$$` by a `$`. A reference `value` gives `None` for stays as written.
///
/// A bare name is `[A-Za-z_][A-Za-z0-9_]*`. A braced one is any text with no `$`, `{` or `}` in it,
/// so `value` is asked for `AWS::Region` or `PORT:-80` whole.
///
/// ```
/// use grippo::text::expand_vars;
///
/// let value = |name: &str| (name == "USER").then_some("ada");
/// assert_eq!(expand_vars("/home/${USER}/$DIR for $$5", value), "/home/ada/$DIR for $5");
/// ```
#[must_use]
pub fn expand_vars<'t, S: AsRef<str>>(
    text: &'t str,
    mut value: impl FnMut(&'t str) -> Option<S>,
) -> Cow<'t, str> {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut copied, mut at) = (0, 0);
    while let Some(i) = memchr::memchr(b'$', &bytes[at..]) {
        let dollar = at + i;
        at = dollar + 1;
        // Where the name starts and ends, and where the reference does.
        let (start, end, past) = match bytes.get(at) {
            Some(b'$') => {
                put(&mut out, text, copied..at, "");
                at += 1;
                copied = at;
                continue;
            }
            Some(b'{') => match memchr::memchr3(b'}', b'{', b'$', &bytes[at + 1..]) {
                Some(len) if bytes[at + 1 + len] == b'}' => (at + 1, at + 1 + len, at + 2 + len),
                _ => continue,
            },
            _ => {
                let end = at + name_len(&bytes[at..]);
                (at, end, end)
            }
        };
        if start == end {
            continue;
        }
        at = past;
        if let Some(value) = value(&text[start..end]) {
            put(&mut out, text, copied..dollar, value.as_ref());
            copied = at;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// Writes a stretch of `text` and the value behind it, with room for the rest made the first time.
fn put(out: &mut String, text: &str, stretch: Range<usize>, value: &str) {
    if out.capacity() == 0 {
        out.reserve(text.len() + value.len());
    }
    out.push_str(&text[stretch]);
    out.push_str(value);
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::prelude::*;
    use regex::{Captures, Regex};

    use super::super::shared_tests::corpus;
    use super::*;

    /// `string.Template`'s pattern, with any text in the braces.
    static REFERENCE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$(?:(\$)|([A-Za-z_][A-Za-z0-9_]*)|\{([^${}]+)\})").unwrap());

    /// Two names in three have a value.
    fn value(name: &str) -> Option<String> {
        (!name.len().is_multiple_of(3)).then(|| format!("<{name}>"))
    }

    /// Holds one text to the pattern and says how many names it holds.
    fn holds(text: &str) -> usize {
        let (mut names, mut wanted) = (Vec::new(), Vec::new());
        let have = expand_vars(text, |name| {
            names.push(name);
            value(name)
        });
        let want = REFERENCE.replace_all(text, |c: &Captures<'_>| {
            let Some(name) = c.get(2).or_else(|| c.get(3)) else {
                return "$".to_owned();
            };
            wanted.push(name.as_str().to_owned());
            value(name.as_str()).unwrap_or_else(|| c[0].to_owned())
        });
        assert_eq!(have, want, "{text:?}");
        assert_eq!(names, wanted, "{text:?}");
        assert!(text.contains('$') || matches!(have, Cow::Borrowed(_)));
        names.len()
    }

    #[test]
    fn real_templates_read_as_the_pattern() {
        let mut names = 0;
        for tag in ["env-templates", "yaml", "commands", "naughty", "text"] {
            for (_, _, bytes) in corpus::files(tag) {
                names += holds(&String::from_utf8_lossy(&bytes));
            }
        }
        assert!(names > 200, "{names} references");
    }

    #[test]
    fn a_dollar_that_starts_no_reference_is_text() {
        for (text, names) in [
            ("", 0),
            ("$", 0),
            ("$$", 0),
            ("$$$", 0),
            ("$$$A", 1),
            ("$${A}", 0),
            ("${", 0),
            ("${}", 0),
            ("${A", 0),
            ("$ {A}", 0),
            ("${A}}", 1),
            ("${${A}}", 1),
            ("${A:-${B}}", 1),
            ("${A:- b}", 1),
            ("${A$B}", 1),
            ("$1", 0),
            ("${1}", 1),
            ("$A.B-$C$D", 3),
            ("$_", 1),
            ("$\u{e9}${\u{e9}}", 1),
            ("a$A$", 1),
        ] {
            assert_eq!(holds(text), names, "{text:?}");
        }
    }

    proptest! {
        #[test]
        fn any_text_reads_as_the_pattern(
            text in "([$]|[{}]|[A-Za-z0-9_]{1,3}|:-|\\PC){0,30}",
        ) {
            holds(&text);
        }
    }

    #[test]
    fn the_cost_grows_with_the_text() {
        let mut tally = corpus::Tally::default();
        for seed in ["${", "$", "${a", "$a", "a", "${a} ", "{}"] {
            tally.scales("expand", seed.as_bytes(), corpus::Join::NONE, |text| {
                let text = std::str::from_utf8(text).unwrap();
                std::hint::black_box(expand_vars(text, |_| None::<&str>));
            });
        }
        tally.finish("expand_vars");
    }
}
