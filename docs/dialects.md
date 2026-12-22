# Dialects

`strmatch` reads a regex written for Java, PCRE2, JavaScript or Python the way that engine reads it, or refuses it by name. Where a dialect reads a pattern differently from its engine, the section on it says so. grippo uses none of these engines. Its own readers rewrite a pattern for the regex engines, and the real engines only check the readers. Replacement templates read the same way, for those engines and for sed.

The module, its features and where it lives:

| Module | Features | Source |
| --- | --- | --- |
| `grippo::strmatch` | `strmatch`, `backtracking` for lookaround | `crates/grippo/src/sub/strmatch/` |

## Why other languages

You call grippo from Rust or Python, but your patterns and your data come from everywhere:

- People copy regexes and grok patterns from Java, JavaScript, PHP and other projects. grippo runs one as its own engine would, or names what it can't run.
- Software in every language writes the text you read, and each writes dates, numbers and URLs its own way. So grippo has [Java's date patterns](time.md#java-style-date-patterns), [Java's number readings](convert.md#javas-readings) and [Java's URI rules](uri.md#the-java-reading) too.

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

The dialect reads a pattern through an allowlist of Java's grammar and rewrites it to the regex crate's syntax once at build time. Anything outside the list fails with `BuildError::Dialect`, its hint naming the construct. A Java pattern is read as Java reads it, or refused, apart from the differences listed after the options.

- `\Q...\E`, or to the end - each character as itself, in a class or out, and a quantifier after `\E` repeats the last one
- `\h` `\H` `\v` `\V` - Java's horizontal and vertical whitespace sets, as a class that `&&` takes whole
- `\R` - `\r\n`, else one character of `\v`, tried in that order
- `\Z`, `$` - before a final line terminator, or at the end. `\z` is the end
- `\b` `\B` - ASCII word boundaries, as Java 19 and later read them <!-- doclint-disable-line DOC-AGE-2 -->
- `\d` `\w` `\s` and their negations - ASCII sets
- `\t \n \r \f \a \e`, `\xhh`, `\x{h...h}`, `\uhhhh` and a surrogate pair of them, `\0n` to `\0377`, `\cX`, `\` before punctuation - the one character each names

Properties and classes:

- `\p{Alpha}` and the other bare POSIX names - ASCII, as Java reads them
- `\p{Lu}`, `\pL`, `\p{IsLu}`, `\p{gc=Lu}`, `\p{IsLatin}`, `\p{sc=Latin}` - Unicode general categories, and the scripts on a fixed list
- `\p{javaLowerCase}` `\p{javaUpperCase}` - Unicode `Lowercase` and `Uppercase`
- classes, ranges, nested union `[a[b]]`, intersection `[a-z&&[^aeiou]]` - as Java reads them

Groups, flags and the backtracking cases:

- `(?<name>...)` - a group named by an ASCII letter then letters and digits
- `(?s)`, `(?-s)`, `(?s:...)` - the dot matching every character
- a leading `(?i)` on its own - ASCII case folding for that pattern alone, in a set too
- possessive `*+ ++ ?+ {n,m}+`, atomic `(?>...)`, lookaround, `\1`, `\k<name>` - the backtracking [tier](strmatch.md#tiers) with `backtracking(true)`

It refuses, by name:

- the flags `(?U)`, `(?d)`, `(?m)`, `(?x)`, `(?c)` and `(?u)`, `(?iu)`, and an `i` anywhere but a leading `(?i)`.
- a property under `(?i)`, an `\p{Is...}` POSIX name, binary properties, blocks `\p{In...}`, other `java` names and `\p{Cs}`.
- `\G`, `\X`, `\N{...}`, `\b{g}`, `\u{...}`, a lone surrogate, and an escape letter Java has no meaning for.
- the regex crate's `--` and `~~` in a class, a `-` after a range or a class, `\v` or `\h` as a range end, a class nested in a negated class, `&&` with nothing on one side or in a negated class, and `\R`, `\Z`, `\b` or a backreference in a class.
- a quantifier with nothing to repeat, one after another, and a `{` that isn't an interval.

It also refuses:

- groups and classes nested more than 128 deep.
- a repeated `\R`, alone or in a group, as Java repeats it without giving back the `\n` of a `\r\n`.
- `(?P<...>`, a group name used twice, and one that isn't a Java name.
- a construct needing the backtracking tier without `backtracking(true)`, and with a `(?i)`, as that tier folds case by Unicode.

Java's `Matcher.matches()` is `^(?:p)\z` under `Dialect::Java`: the whole text or no match, so `a` misses `a\n`. The group is non-capturing, so the groups and names of `p` keep their numbers and `captures` reads them as `Matcher.group(n)` and `group(name)` do, with `None` for a group that took no part.

`StrMatcher::dialect` says which dialect read a pattern. A setter called after `dialect()` changes that setting alone, and the matcher then reads it the Rust way. Empty matches fall between characters, as in Java, and never inside a UTF-8 sequence.

The four options each work alone too:

- `StrMatcherBuilder::ascii_classes(true)` reads `\d`, `\w` and `\s`, and their negations, as `[0-9]`, `[0-9A-Za-z_]` and `[\t\n\x0B\x0C\r ]`, inside a class or out. `\b` stays Unicode. A pattern that turns on verbose mode fails with `BuildError::Dialect`.
- `StrMatcherBuilder::java_line_end(true)` reads `$` as the end, or just before a line terminator that ends the haystack (`\n`, `\r\n`, `\r`, U+0085, U+2028, U+2029), never between `\r` and `\n`. `\d+$` finds `12` in `12\n`. `\z` stays the end.
- `StrMatcherBuilder::java_dot(true)` reads `.` as any character but a line terminator, so `a.b` misses `a\rb` and `.*$` stops at `ab` in `ab\r`. Under the s flag, `(?s)` or `(?s:...)`, `.` matches anything as before. A byte-level `.` under `(?-u)` leaves out `\n` and `\r`.
- `StrMatcherBuilder::java_empty_matches(true)` iterates as `Matcher.find` does. A match may be empty where the last one ended, and the search after an empty match resumes one character on. Replacing `.*` with `X` gives `XX\nX` for `ab\n`, and `\s*` gives `XaXX1X` for `a 1`. A pattern that can't match empty iterates as before.

`StrMatcherBuilder::crlf(true)` isn't Java's. It reads `\r\n`, `\n` and a lone `\r` as line ends, as `(?R)` does. `.` leaves out `\r` and `\n`, and `(?m)^` and `(?m)$` hold at each end and never inside a `\r\n`, so a CRLF file reads as its LF twin. `$` without `(?m)` stays the end.

A class of up to 16 bytes is small enough for the literal tiers, so `\d` and `\s` alone run on the literal-set automaton. ASCII `\w` has 63 bytes and runs on the regex engine.

`java_line_end` leaves a pattern with no `$` as it was. One with a `$` keeps its tier and runs unchanged on a haystack that ends in no terminator. On one that does, a literal such as `\.log$` is tested at both places `$` holds. Any other pattern runs a regex with `$` rewritten to an optional terminator then the end. The terminator sits in a hidden group, so the match and its groups end where Java's `$` stood, at the cost of a capture search.

The rewrite holds while nothing after a `$` reads the haystack. `a$\n`, `\d+$\s*` and `a$\b` fail with `BuildError::Dialect`, or run on the backtracking tier with `backtracking(true)`, which reads `$` with a lookahead, as in `(..)(?!$)`. That tier builds the pattern twice and runs the lookahead form only on a haystack that ends in a terminator. So `(..)(?!$)` costs the same as the plain pattern on a line without one. A multi-line `$` always fails, because Java's also holds before `\r`, U+0085, U+2028 and U+2029.

`java_dot` rewrites each `.` in the parsed pattern once at build time, and a `.` sends a pattern to the regex tier with or without it. The regex tiers read the flags it sits under from the parser. The backtracking tier reads them from the pattern's text, which fails with `BuildError::Dialect` in verbose mode. `java_empty_matches` runs each search from where Java's would start, and covers `find_iter`, `captures_iter`, the replaces and the splits. A `StrMatcherSet` keeps a pattern that can match empty out of its shared automaton.

With all four options set, Java still differs in two places:

- `split` gives the pieces between the matches. Java's `split` also drops the leading empty piece an empty match at the start makes, and with no limit the trailing empty pieces.
- Java counts UTF-16 units, so after an empty match before a character outside the Basic Multilingual Plane (BMP) it may search between the character's two halves. Here the search steps over the whole character.

## PCRE2 regexes

`StrMatcherBuilder::dialect(Dialect::Pcre)` reads a pattern as PCRE2 reads it in UTF mode without UCP (Unicode character properties), with the default newline (LF) and `\R` as every Unicode line break. It is the same variant grok reads as a lenient PCRE, and here it is strict: a construct outside the allowlist fails with `BuildError::Dialect`, its hint naming it. A modifier such as `/i` goes in as a leading `(?i)`.

- `\d` `\w` `\s` `\h` `\v` and their negations, `\b` `\B`, POSIX `[[:alpha:]]` - ASCII sets, with `\h` and `\v` as PCRE2's own lists. `\s` includes U+000B
- `\p{Lu}`, `\pL`, `\p{L&}`, `\p{Any}`, `\p{Greek}` - general categories and the scripts on a fixed list. A bare script name is PCRE2's script extension, as in version 10.40 and later <!-- doclint-disable-line DOC-AGE-1 -->
- `\a \e \f \n \r \t`, `\0nn`, `\xhh`, `\x{h...h}`, `\o{...}`, `\cX`, `\Q...\E`, `\N` - the character or characters each names
- `$`, `\Z` - the end, or before a final `\n`. `\z` is the end, `\A` the start
- `^` and `$` under `(?m)` - the start and after each `\n` but a final one, and the end and before each `\n`
- `.` - any character but `\n`

Flags, braces and the backtracking cases:

- `(?i)`, `(?s)`, `(?m)`, `(?x)`, `(?i:...)`, `(?-i)` - flags, scoped to the group. The x flag skips white space and `#` comments here
- `{` that opens no interval - the brace
- a `^` under `(?m)` that may end a match, as in `\n^`, `\R`, possessive repeats, atomic groups, lookaround, `\1`, `\k<name>`, `\g{n}` - the backtracking tier with `backtracking(true)`
- `.+\R`, `\R?\s`, `\S+\h`, `\h?\S` - possessive on the backtracking tier, as PCRE2 makes it, where a repeat of `.`, `\R`, `\S`, `\h` or `\v` shares a character with what follows

A class is built as a set of characters and written out whole, so `(?i)` folds its literals and ranges and leaves `\w` alone, as PCRE2 does. A `\p{Lu}`, `\p{Ll}` or `\p{Lt}` under `(?i)` is `\p{L&}`.

It refuses, by name:

- `\G`, `\K`, `\X`, `\C`, `\N{...}`, `(*VERB)`, recursion and subroutine calls, conditionals, branch reset `(?|`, the flags `(?J)`, `(?U)`, `(?n)` and `(?xx)`, and `\u`, `\L` and friends that PCRE2 rejects.
- `{,m}` and `{ n }`, which PCRE2 reads as an interval only from version 10.43, and a `\x` with no digits. <!-- doclint-disable-line DOC-AGE-1 -->
- a class range whose end is `\d` or `[:alpha:]`, a `-` after a class, a range backwards, and `[[.a.]]`.
- `\1` to `\9` before their group closes, and two or more digits, which PCRE2 reads as a backreference or an octal character by how many groups follow.
- a backreference under `(?i)`, which the backtracking tier compares as written.
- one of those repeats before a lookbehind's end or a possessive group, or ending a group PCRE2 copies for a count such as `{2}` or `{1,3}`, where PCRE2 reads each copy apart. A repeat before such a group reads as PCRE2's does.
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch. PCRE2 retries at the same place for a longer match after an empty one, and the search here moves on a character.

An empty match may follow a match and the search after an empty match resumes one character on, as `Dialect::Java` iterates. `(?m)^` skips the end of a haystack that ends in a newline, as PCRE2's does.

## JavaScript regexes

`StrMatcherBuilder::dialect(Dialect::JavaScript)` reads a `/source/flags` literal, or a bare source with no flags when the text doesn't start with `/`. A text that starts with `/` is a literal, so write `\/` first for a source that begins with a slash. The flags `d` and `g` change nothing a search for every match sees and are read. `i`, `m`, `s` and `u` are read as below. `y` and `v` fail by name.

- `\d` `\w`, `\s` - ASCII digits and word characters, and JavaScript's own white space, which includes U+FEFF and leaves out U+0085. `\w` under both `i` and `u` also takes U+017F and U+212A
- `.` - any character but `\n`, `\r`, U+2028 and U+2029, or any character under `s`
- `$`, `^` - the end and the start. Under `m` they also hold at `\r`, U+2028 and U+2029, on the backtracking tier
- `i` without `u` - `Canonicalize` as JavaScript runs it: a character folds with those that share its upper case, and `k` doesn't match the Kelvin sign
- `i` with `u` - Unicode simple case folding
- `\u{...}`, `\p{Lu}`, `\p{Script=Greek}`, `\p{ASCII}` - with `u` only, as general categories (short and long names), scripts, and a few binary properties
- `[^]`, `[]` - any character, and none
- lookaround, `\1`, `\k<name>`, `m` - the backtracking tier with `backtracking(true)`

A search resumes where the last match ended, as `lastIndex` leaves it, so an empty match may sit right after a match and at the end of the haystack. After an empty match it moves on one character.

Without `u`, JavaScript reads a character outside the BMP as two units, and `strmatch` reads it as one, as `u` does. `/^.$/` matches such a character here and not in JavaScript, and `/^..$/` the reverse. The two agree on a haystack with none, and no flag changes that here.

It refuses, by name:

- the legacy octal and identity escapes of the web-compatibility rules, and `\k` with no named group.
- an interval with its bounds backwards or past 1000, and a lone `{` under `u`.
- a group repeated more than once that can match empty. JavaScript rejects an iteration that matches nothing and backtracks into a longer one, which the regex engines don't.
- an optional group that tries empty before a longer match, such as `(?:|a)?`.
- a capture that an iteration of its repeat may leave unset, one in a lookaround included, and an optional group with a capture that can match empty, such as `(a*)?`. JavaScript clears a group's captures at each iteration, and the regex engines keep the last one.
- a group that holds a capture and repeats zero times (`{0}`).
- a quantifier after an anchor or lookaround, a class range ending in `\d`, a `-` after a class, the modifiers `(?i:...)` and a group name used twice.
- a backreference inside a lookbehind, one under `i`, and a capture group inside a lookbehind. Any other backreference is read only when its group has always taken part by then, since JavaScript matches the empty string for one that hasn't and the backtracking tier fails.
- `\b` under both `i` and `u`, as JavaScript then counts U+017F and U+212A as word characters.
- `\u` surrogate escapes, and a character outside the BMP before a quantifier or in a class without `u`.

## Python regexes

`StrMatcherBuilder::dialect(Dialect::Python)` reads a pattern as CPython 3.14's `re` reads a str pattern. Flags go in as leading groups, so `re.I | re.A` is `(?ai)`. A construct outside the list below fails with `BuildError::Dialect`, its hint naming it.

- `\w`, `\d`, `\s` - Unicode. `\w` is what `str.isalnum` accepts and `_`, `\d` is Nd, and `\s` adds U+001C to U+001F, U+0085 and U+00A0
- `(?a)` - ASCII `\w \d \s \b` and ASCII-only case folding
- `(?i)` - CPython's folding, written out per character, including `i` matching U+0131 and U+0130, `s` matching U+017F and `k` matching the Kelvin sign
- `(?P<name>...)`, `(?P=name)`, `(?#...)`, `\1` - named and numbered groups, backreferences and comments
- `\A`, `\Z`, `\z` - the start, and the end. `\z` is read as the end as 3.14 does
- `$` - the end, or before a final `\n`. Under `m` it also holds before every `\n`

Flags, escapes and the backtracking cases:

- `(?aimsux)` at the start, `(?i:...)`, `(?-i:...)` - flags for the whole pattern, and scoped to a group for `i m s x`
- `{,n}` - zero to n
- `\x41`, `\u00e9`, `\U0001f600`, `\101`, `\0` - the character each names
- `(?>...)`, `a++`, lookaround, `\1`, a Unicode `\b` or `\B` - the backtracking tier with `backtracking(true)`. A lookbehind must be one width, as CPython requires

After an empty match the search moves on one character. CPython first looks for a non-empty match at the same place, so grippo refuses the patterns where the two differ, as listed below.

It refuses, by name:

- what CPython rejects: the `L` flag on a str pattern, a flag group in the middle of the pattern or one that turns a flag off with no colon, `a` and `u` together, a lookbehind of more than one width, a backreference to a group that isn't closed, a name used twice, a repeat of a repeat, `\8` and `\9` in a class, an octal past `\377` and a range backwards.
- what CPython reads and this doesn't: a backreference in a lookbehind, conditionals `(?(1)a|b)`, `\N{name}`, `a` or `u` inside a scoped group, a backreference under `i` (CPython compares by case folding, the backtracking tier as written) and a capture group in a lookbehind.
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch, where CPython's retry at the same place would find a longer match.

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

`replacement` never fails. For Python and sed it falls back to the text as written where `try_replacement` would fail. For Java a missing group writes nothing, and text Java throws on is kept as written. The exception is `${1}` and `${a_b}`, which read as group references although `try_replacement` refuses them.

## How the dialects are checked

Each dialect is checked against the engine it reads: `java.util.regex` for Java, `pcre2test` for PCRE2, node for JavaScript and CPython for Python. The replacement syntaxes are checked against node, CPython and GNU sed.

- The checks run over patterns taken from public code under permissive licences, each on a set of haystacks, and over seeded random patterns.
- A pattern the dialect can't read is refused by name and never read another way.
- The Python character tables are written from CPython itself.
- Fewer patterns read without the backtracking tier, because the ones that need it are refused as well.

See [`strmatch`](strmatch.md#tiers) for the tiers a dialect pattern lands on.
