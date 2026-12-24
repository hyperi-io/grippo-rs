# Dialects

`strmatch` reads a regex written for Java, PCRE2, JavaScript or Python the way that engine reads it, or rejects it by name. Where a dialect reads a pattern differently from its engine, [the dialect reference](dialects-reference.md) says so. grippo uses none of these engines. Its own readers rewrite a pattern for the regex engines, and the real engines only check the readers. Replacement templates read the same way, for those engines and for sed.

The module, its features and where it lives:

| Module | Features | Source |
| --- | --- | --- |
| `grippo::strmatch` | `strmatch`, `backtracking` for lookaround | `crates/grippo/src/sub/strmatch/` |

## Why other languages

You call grippo from Rust or Python, but your patterns and your data come from everywhere:

- People copy regexes and grok patterns from Java, JavaScript, PHP and other projects. grippo runs one as its own engine would, or names what it can't run.
- Software in every language writes the text you read, and each writes dates, numbers and URLs its own way. So grippo has [Java's date patterns](time-reference.md#java-style-date-patterns), [Java's number readings](convert.md#javas-readings) and [Java's URI rules](uri.md#the-java-reading) too.

So a dialect stays or goes on how many people meet its patterns or its output, not on the language grippo is written in.

## Java regexes

`StrMatcherBuilder::dialect(Dialect::Java)` reads a regex the way Java does, which the regex crate doesn't. It reads Java's own syntax and turns on `ascii_classes`, `java_line_end`, `java_dot` and `java_empty_matches` together. Replacements are read with `ReplaceSyntax::Java` (see [replacement syntaxes](#replacement-syntaxes)).

```rust
use grippo::Dialect;
use grippo::strmatch::StrMatcher;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let m = StrMatcher::builder().dialect(Dialect::Java).build(r"\p{Alpha}+\h*\Z")?;
    assert_eq!(m.dialect(), Dialect::Java);
    Ok(())
}
```

A pattern is read as Java reads it, or rejected by name. [The Java reference](dialects-reference.md#java-regexes) has what reads, what's rejected, the four options the dialect turns on and where the answer still differs from Java's.

## PCRE2 regexes

`StrMatcherBuilder::dialect(Dialect::Pcre)` reads a pattern as PCRE2 reads it in UTF mode without UCP (Unicode character properties), with the default newline (LF) and `\R` as every Unicode line break. It is the same variant grok reads as a lenient PCRE, and here it is strict: a construct outside the allowlist fails with `BuildError::Dialect`, its hint naming it. A modifier such as `/i` goes in as a leading `(?i)`.

[The PCRE2 reference](dialects-reference.md#pcre2-regexes) has what reads and what's rejected.

## JavaScript regexes

`StrMatcherBuilder::dialect(Dialect::JavaScript)` reads a `/source/flags` literal, or a bare source with no flags when the text doesn't start with `/`. A text that starts with `/` is a literal, so write `\/` first for a source that begins with a slash. The flags `d` and `g` change nothing a search for every match sees and are read. `i`, `m`, `s` and `u` are read, and `y` and `v` fail by name.

Without the `u` flag, a character outside the Basic Multilingual Plane is one unit here and two in JavaScript. [The JavaScript reference](dialects-reference.md#javascript-regexes) has what reads and what's rejected.

## Python regexes

`StrMatcherBuilder::dialect(Dialect::Python)` reads a pattern as CPython 3.14's `re` reads a str pattern. Flags go in as leading groups, so `re.I | re.A` is `(?ai)`. A construct outside [the list](dialects-reference.md#python-regexes) fails with `BuildError::Dialect`, its hint naming it.

## Replacement syntaxes

A replacement template reads `$` and `\` by one of six syntaxes, chosen with `ReplaceSyntax`. They need no dialect on the pattern: the matcher reads a template against its own groups. `JavaScript`, `Python` and `Sed` read a replacement the way `String.prototype.replace`, `re.sub` and GNU sed's `s` do.

- `Rust` reads `$N`, `$name`, `${N}`, `${name}` and `$$`. A name runs as far as letters, digits and `_` go, so `$1_x` is the group named `1_x`.
- `Java` reads `$N` taking another digit only while the number still names a group. So `$1_x` is group 1 then `_x`, and `$10` over three groups is group 1 then `0`. `${name}` is a named group, and `\` writes the next character as text. A missing group writes nothing, and anything else Java throws on is kept as written.
- `JavaScript` reads `$&` as the match, `` $` `` and `$'` as the haystack before and after it, `$$` as a dollar, `$1` to `$99` (two digits when they name a group, else one) and `$<name>` for a pattern with named groups. Every other `$` is text, and a template never fails.
- `Python` reads `\1` to `\99`, `\g<1>`, `\g<name>`, `\g<0>`, the escapes `\a \b \f \n \r \t \v \\`, `\0` with up to two octal digits and `\ddd` as an octal character. A `\` before a character that isn't an ASCII letter stays as written, and `$` is text.
- `Sed` reads `&` and `\0` as the match, `\1` to `\9`, `\&` as an ampersand, `\n \t \a \f \v \r`, `\cX`, `\dNNN`, `\oNNN` and `\xHH`. A `\` before any other character writes it. A character from `\d`, `\o` or `\x` is never a reference.
- `Literal` writes the text as given.

`try_replacement` fails where the engine does, and the `ReplaceError` says which.

- For Python that's a group number or name the pattern lacks, a malformed `\g<...>`, a bad escape such as `\q` or `\u`, an octal escape past `\377`, and a trailing `\`.
- For sed it's a group past the last, a trailing `\`, an unescaped newline, a malformed `\c` escape, and the case conversions `\L \U \l \u \E`, which aren't read.
- For Java it's where Java throws: a `$` at the end or before neither a digit nor `{`, `$N` past the last group, `${1}`, `${name}` with no such group, and a `\` at the end.

`replacement` never fails. For Python and sed it falls back to the text as written where `try_replacement` would fail. For Java a missing group writes nothing, and text Java throws on is kept as written. The exception is `${1}` and `${a_b}`, which read as group references although `try_replacement` rejects them.

## How the dialects are checked

Each dialect is checked against the engine it reads: `java.util.regex` for Java, `pcre2test` for PCRE2, node for JavaScript and CPython for Python. The replacement syntaxes are checked against node, CPython and GNU sed.

- The checks run over patterns taken from public code under permissive licences, each on a set of haystacks, and over seeded random patterns.
- A pattern the dialect can't read is rejected by name and never read another way.
- The Python character tables are written from CPython itself.
- Fewer patterns read without the backtracking tier, because the ones that need it are rejected as well.

See [`strmatch`](strmatch.md#tiers) for the tiers a dialect pattern lands on.
