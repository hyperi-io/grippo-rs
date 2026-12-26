// Project:   grippo
// File:      crates/grippo/src/sub/core/dialect.rs
// Purpose:   The regex language a pattern is written in
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The regex language a pattern is written in, so a pattern taken from
//! another language reads as it does there or is refused by name.

/// The regex language a pattern is written in. Rust's regex syntax is the
/// default. Config writes it in lower case: `rust`, `java`, `oniguruma`,
/// `javascript`, `python`, `pcre`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(
    all(feature = "grok", feature = "schemars"),
    derive(schemars::JsonSchema)
)]
#[non_exhaustive]
pub enum Dialect {
    /// Rust's regex syntax, as written.
    #[default]
    Rust,
    /// Java's `java.util.regex`: `\d`, `\w`, `\s` and `\b` are ASCII, `$`
    /// holds before a final line terminator, `.` stops at every Java line
    /// terminator, an empty match may follow a match, and Java's own syntax
    /// reads as Java reads it. strmatch reads it, and grok doesn't yet.
    Java,
    /// Oniguruma's Ruby syntax, as joni and Onigmo run it (Elasticsearch,
    /// Logstash, Fluent Bit): `^` and `$` match at lines, an `m` flag such as
    /// `(?m)` lets `.` cross a newline, `\<` and `\>` are the brackets
    /// themselves, `\R` is one line break (`\r\n`, or one of LF, VT, FF, CR,
    /// NEL, LS and PS), `\d`, `\w` and `\s` are ASCII while `\b` and the POSIX
    /// brackets such as `[[:alpha:]]` are Unicode, `\x{41 42}` and `\o{101 102}`
    /// are `A` then `B`, `(?x)` leaves a space or `#` in a class as the
    /// character, and a final `$` allows one line terminator. `x*+`, `x++` and
    /// `x?+` are possessive, held to [`Dialect::Pcre`]'s rule, and `x{1,2}+`
    /// repeats the counted `x`.
    /// `GrokBuilder::ascii_classes(false)` reads `\d`, `\w` and `\s` as
    /// Oniguruma's default syntax does, in VRL and the `grok` crate. grok reads
    /// it, and strmatch doesn't yet.
    Oniguruma,
    /// JavaScript's `RegExp`: `\d` and `\w` are ASCII, `\s` is JavaScript's own
    /// set, `.` stops at `\n`, `\r`, U+2028 and U+2029, `$` holds at the end
    /// alone, an empty match may follow a match, and JavaScript's own syntax
    /// reads as JavaScript reads it. Text is read as characters, so without
    /// the `u` flag a character past U+FFFF is one `.`, where `RegExp` reads
    /// two units. strmatch reads it, and grok doesn't yet.
    JavaScript,
    /// Python's `re` on a `str`: Unicode `\d`, `\w`, `\s` and `\b` unless
    /// the a flag is set, case folding as `re` does, `$` before a final `\n`,
    /// an empty match that may follow a match, and Python's own syntax reads
    /// as Python reads it. strmatch reads it, and grok doesn't yet.
    Python,
    /// PCRE, for a pattern written for a PCRE engine. grok reads it
    /// leniently: `\<` and `\>` are the brackets themselves, a `{` that opens
    /// no interval is the brace, and a `[` inside a class is the bracket
    /// unless it opens `[:name:]`. A branch-reset group `(?|` is a plain
    /// group, since fields go by name. A possessive repeat of one class, such
    /// as `[^"]*+`, builds where what follows can never use a character it
    /// gave back, which makes it the greedy repeat. Definitions stay as
    /// written in Rust's syntax. strmatch reads PCRE2 strictly, as pcre2test reads it in
    /// UTF mode: ASCII `\d`, `\w`, `\s` and `\b`, `$` before a final `\n`, an
    /// empty match that may follow a match, and PCRE2's own syntax, or a
    /// refusal by name.
    Pcre,
}

/// How long the name is in the POSIX `[:name:]`, `[.name.]` or `[=name=]` that
/// `text` starts with. As `check_posix_syntax` in PCRE2's `src/pcre2_compile.c`
/// does, it looks no further than a `]` or the next `[` and mark.
pub(crate) fn posix_end(text: &str) -> Option<usize> {
    let [b'[', mark @ (b':' | b'.' | b'='), name @ ..] = text.as_bytes() else {
        return None;
    };
    let mut i = 0;
    loop {
        i += match name.get(i..i + 2)? {
            [a, b']'] if a == mark => return Some(i),
            [b'[', b] if b == mark => return None,
            [b']', _] => return None,
            br"\\" | br"\]" => 2,
            _ => 1,
        };
    }
}
