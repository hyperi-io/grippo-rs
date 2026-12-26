// Project:   grippo
// File:      crates/grippo/src/sub/text/names.rs
// Purpose:   Code names split into words and written in another case
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A word ends at any character that isn't a letter or a digit, between a small letter and a
//! capital, and before the last capital of a run with a small letter behind it: `HTTPServer2Go` is
//! `HTTP`, `Server2` and `Go`. A digit stays with the letters before it. These are the rules of the
//! heck crate.

use std::borrow::Cow;
use std::ops::Range;

/// The words of a code name, as written.
///
/// ```
/// use grippo::text::name_words;
///
/// let words: Vec<_> = name_words("HTTPServerError some-kebab_id2").collect();
/// assert_eq!(words, ["HTTP", "Server", "Error", "some", "kebab", "id2"]);
/// ```
pub fn name_words(name: &str) -> impl Iterator<Item = &str> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let word = next_word(name, at, Digits::Joined)?;
        at = word.end;
        Some(&name[word])
    })
}

/// `name` in `snake_case`, borrowed where it already is and holds ASCII alone.
///
/// ```
/// assert_eq!(grippo::text::to_snake_case("HTTPServerError"), "http_server_error");
/// ```
#[must_use]
pub fn to_snake_case(name: &str) -> Cow<'_, str> {
    write(name, "_", false, false)
}

/// `name` in `kebab-case`, borrowed where it already is and holds ASCII alone.
///
/// ```
/// assert_eq!(grippo::text::to_kebab_case("userId2"), "user-id2");
/// ```
#[must_use]
pub fn to_kebab_case(name: &str) -> Cow<'_, str> {
    write(name, "-", false, false)
}

/// `name` in `camelCase`, borrowed where it already is and holds ASCII alone.
///
/// ```
/// assert_eq!(grippo::text::to_camel_case("http_server_error"), "httpServerError");
/// ```
#[must_use]
pub fn to_camel_case(name: &str) -> Cow<'_, str> {
    write(name, "", false, true)
}

/// `name` in `PascalCase`, borrowed where it already is and holds ASCII alone.
///
/// ```
/// assert_eq!(grippo::text::to_pascal_case("http_server_error"), "HttpServerError");
/// ```
#[must_use]
pub fn to_pascal_case(name: &str) -> Cow<'_, str> {
    write(name, "", true, true)
}

/// How [`next_word`] reads digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digits {
    /// They stay with the letters before them.
    Joined,
    /// They are words of their own, and a letter with no case reads as a small one.
    #[cfg(feature = "scrub")]
    Apart,
}

/// Where the first word at or after `at` is.
pub(crate) fn next_word(name: &str, at: usize, digits: Digits) -> Option<Range<usize>> {
    let joined = digits == Digits::Joined;
    let start = at + name[at..].find(char::is_alphanumeric)?;
    // Whether the last cased letter is a capital, and where it is if the one before was too.
    let (mut capital, mut run) = (None, None);
    let mut number = None;
    for (i, c) in name[start..].char_indices() {
        let letter = joined || c.is_alphabetic();
        let upper = c.is_uppercase();
        let lower = c.is_lowercase() || (!joined && letter && !upper);
        let turns = (upper && capital == Some(false)) || *number.get_or_insert(!letter) == letter;
        let end = if turns || !c.is_alphanumeric() {
            Some(start + i)
        } else {
            run.filter(|_| lower)
        };
        if let Some(end) = end {
            return Some(start..end);
        }
        run = capital.filter(|_| upper).map(|_| start + i);
        capital = if upper || lower { Some(upper) } else { capital };
    }
    Some(start..name.len())
}

/// The words of `name` in small letters with `between` them, the first and the rest with a capital
/// where asked.
fn write<'a>(name: &'a str, between: &str, first: bool, rest: bool) -> Cow<'a, str> {
    let name = name.trim_start_matches(|c: char| !c.is_alphanumeric());
    let mut out = String::new();
    // While `out` is empty, what is written is `name[..at]`.
    let mut at = 0;
    while let Some(word) = next_word(name, at, Digits::Joined) {
        let (gap, capital) = if at == 0 {
            ("", first)
        } else {
            (between, rest)
        };
        let text = &name[word.clone()];
        let kept = out.is_empty() && name[at..word.start] == *gap && is_written(text, capital);
        if !kept {
            if out.is_empty() {
                out.reserve(name.len() + 8);
                out.push_str(&name[..at]);
            }
            out.push_str(gap);
            push(&mut out, text, capital);
        }
        at = word.end;
    }
    if out.is_empty() {
        return Cow::Borrowed(&name[..at]);
    }
    Cow::Owned(out)
}

/// Whether an ASCII word is small letters already, its first a capital where asked.
fn is_written(word: &str, capital: bool) -> bool {
    let (first, rest) = word.as_bytes().split_at(1);
    let other = if capital {
        u8::is_ascii_lowercase
    } else {
        u8::is_ascii_uppercase
    };
    word.is_ascii() && !other(&first[0]) && !rest.iter().any(u8::is_ascii_uppercase)
}

/// Writes one word, its first letter a capital where asked and the rest small.
fn push(out: &mut String, word: &str, capital: bool) {
    let mut rest = word.chars();
    if capital {
        out.extend(rest.next().into_iter().flat_map(char::to_uppercase));
    }
    let (rest, start) = (rest.as_str(), out.len());
    if rest.is_ascii() {
        out.push_str(rest);
        return out[start..].make_ascii_lowercase();
    }
    out.extend(rest.chars().flat_map(char::to_lowercase));
    // A sigma that ends a word has its own small letter.
    if rest.ends_with('\u{3a3}') {
        out.pop();
        out.push('\u{3c2}');
    }
}

#[cfg(test)]
mod tests {
    use heck::{ToKebabCase, ToLowerCamelCase, ToPascalCase, ToSnakeCase};
    use proptest::prelude::*;

    use super::super::shared_tests::corpus;
    use super::*;

    /// Holds one name to heck in each case, and says how many words it has.
    fn holds(name: &str) -> usize {
        let pairs = [
            (to_snake_case(name), name.to_snake_case()),
            (to_kebab_case(name), name.to_kebab_case()),
            (to_camel_case(name), name.to_lower_camel_case()),
            (to_pascal_case(name), name.to_pascal_case()),
        ];
        for (have, want) in pairs {
            assert_eq!(have, want, "{name:?}");
            let kept = matches!(have, Cow::Borrowed(_));
            assert!(!name.is_ascii() || kept == name.contains(&want), "{name:?}");
        }
        let words: Vec<_> = name_words(name).map(ToSnakeCase::to_snake_case).collect();
        assert_eq!(words.join("_"), to_snake_case(name), "{name:?}");
        words.len()
    }

    #[test]
    fn real_names_read_as_heck_reads_them() {
        let (mut names, mut several) = (0, 0);
        corpus::for_each_record_of(&["names", "audit-json", "yaml", "naughty"], |r| {
            let line = String::from_utf8_lossy(r.bytes);
            let parts = line.split(['"', ' ', ':', '=']);
            for name in parts.filter(|name| name.len() < 200) {
                names += 1;
                several += usize::from(holds(name) > 1);
            }
        });
        assert!(names > 10_000 && several > 1_000, "{several} of {names}");
    }

    #[test]
    fn a_word_ends_where_the_case_turns() {
        for (name, words) in [
            ("", ""),
            ("__", ""),
            ("_a_", "a"),
            ("HTTPServerError", "HTTP Server Error"),
            ("user_id2", "user id2"),
            ("some-kebab name", "some kebab name"),
            ("userID", "user ID"),
            ("OutputS3Uri", "Output S3 Uri"),
            ("aB", "a B"),
            ("AB", "AB"),
            ("ABc", "A Bc"),
            ("A1b", "A1b"),
            ("x86_64", "x86 64"),
            ("GatewayARNs", "Gateway AR Ns"),
            ("\u{391}\u{3b2}\u{393}", "\u{391}\u{3b2} \u{393}"),
        ] {
            holds(name);
            assert_eq!(name_words(name).collect::<Vec<_>>().join(" "), words);
        }
    }

    proptest! {
        #[test]
        fn any_text_reads_as_heck_reads_it(
            name in "([A-Z]{1,3}|[a-z]{1,3}|[0-9]|[-_. ]|[\u{3a3}\u{3c3}\u{1c5}\u{df}\u{130}\u{149}]|\\PC){0,12}",
        ) {
            holds(&name);
        }
    }

    #[test]
    fn the_cost_grows_with_the_text() {
        let mut tally = corpus::Tally::default();
        for seed in ["A", "a", "aB", "ABc", "_", "a_", "1", "\u{3a3}"] {
            tally.scales("names", seed.as_bytes(), corpus::Join::NONE, |text| {
                std::hint::black_box(to_snake_case(std::str::from_utf8(text).unwrap()));
            });
        }
        tally.finish("to_snake_case");
    }
}
