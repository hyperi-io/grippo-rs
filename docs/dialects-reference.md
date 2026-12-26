# Regex dialect reference

What each dialect reads, rejects and reads differently from its engine. To choose one, start with [dialects](dialects.md).

## Java regexes

The dialect reads a pattern through an allowlist of Java's grammar and rewrites it to the regex crate's syntax once at build time. Anything outside the list fails with `BuildError::Dialect`, its hint naming the construct. A Java pattern is read as Java reads it, or rejected, apart from the differences listed after the options.

- `\Q...\E`, or to the end - each character as itself, in a class or out, and a quantifier after `\E` repeats the last one
- `\h` `\H` `\v` `\V` - Java's horizontal and vertical whitespace sets, as a class that `&&` takes whole
- `\R` - `\r\n`, else one character of `\v`, tried in that order
- `\Z`, `$` - before a final line terminator, or at the end. `\A` is the start, `\z` the end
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

It rejects, by name:

- the flags `(?U)`, `(?d)`, `(?m)`, `(?x)`, `(?c)` and `(?u)`, `(?iu)`, and an `i` anywhere but a leading `(?i)`.
- a property under `(?i)`, an `\p{Is...}` POSIX name, binary properties, blocks `\p{In...}`, other `java` names and `\p{Cs}`.
- `\G`, `\X`, `\N{...}`, `\b{g}`, `\u{...}`, a lone surrogate, and an escape letter Java has no meaning for.
- the regex crate's `--` and `~~` in a class, a `-` after a range or a class, `\v` or `\h` as a range end, a class nested in a negated class, `&&` with nothing on one side or in a negated class, and `\R`, `\Z`, `\b` or a backreference in a class.
- a quantifier with nothing to repeat, one after another, and a `{` that isn't an interval.

It also rejects:

- groups and classes nested more than 128 deep.
- a repeated `\R`, alone or in a group, as Java repeats it without giving back the `\n` of a `\r\n`.
- `(?P<...>`, a group name used twice, and one that isn't a Java name.
- a construct needing the backtracking tier without `backtracking(true)`, and with a `(?i)`, as that tier folds case by Unicode.

For Java's `Matcher.matches()` call `try_spans_at(hay, 0, Hold::Whole, &mut spans)`: the whole text or no match, so `a` misses `a\n`. Groups keep their numbers, with `None` for one that took no part. Python has `fullmatch`.

`StrMatcher::dialect` says which dialect read a pattern. Passing `false` to one of the setters below turns that setting back to the Rust rule. Empty matches fall between characters, as in Java, and never inside a UTF-8 sequence.

The four options each work alone too:

- `StrMatcherBuilder::ascii_classes(true)` reads `\d`, `\w` and `\s`, and their negations, as `[0-9]`, `[0-9A-Za-z_]` and `[\t\n\x0B\x0C\r ]`, inside a class or out. `\b` stays Unicode. A pattern that turns on verbose mode fails with `BuildError::Dialect`.
- `StrMatcherBuilder::java_line_end(true)` reads `$` as the end, or just before a line terminator that ends the haystack (`\n`, `\r\n`, `\r`, U+0085, U+2028, U+2029), never between `\r` and `\n`. `\d+$` finds `12` in `12\n`. `\z` stays the end.
- `StrMatcherBuilder::java_dot(true)` reads `.` as any character but a line terminator, so `a.b` misses `a\rb` and `.*$` stops at `ab` in `ab\r`. Under the s flag, `(?s)` or `(?s:...)`, `.` matches anything as before. A byte-level `.` under `(?-u)` leaves out `\n` and `\r`.
- `StrMatcherBuilder::java_empty_matches(true)` iterates as `Matcher.find` does. A match may be empty where the last one ended, and the search after an empty match resumes one character on. Replacing `.*` with `X` gives `XX\nX` for `ab\n`, and `\s*` gives `XaXX1X` for `a 1`. A pattern that can't match empty iterates as before.

`StrMatcherBuilder::crlf(true)` isn't Java's. It reads `\r\n`, `\n` and a lone `\r` as line ends, as `(?R)` does. `.` leaves out `\r` and `\n`, and `(?m)^` and `(?m)$` hold at each end and never inside a `\r\n`, so a CRLF file reads as its LF twin. `$` without `(?m)` stays the end.

A class of up to 16 bytes is small enough for the literal tiers, so `\d` and `\s` alone run on the literal-set automaton. ASCII `\w` has 63 bytes, so a `\w` alone takes the `Byte` tier.

`java_line_end` leaves a pattern with no `$` as it was. One with a `$` keeps its tier and runs unchanged on a haystack that ends in no terminator. On one that does, a literal such as `\.log$` is tested at both places `$` holds. Any other runs as written, on the line with or without its terminator, where that answers as Java does. The rest run a regex with `$` rewritten to an optional terminator then the end. The terminator sits in a hidden group, so the match and its groups end where Java's `$` stood, at the cost of a capture search.

The rewrite holds while nothing after a `$` reads the haystack. `a$\n`, `\d+$\s*` and `a$\b` fail with `BuildError::Dialect`, or run on the backtracking tier with `backtracking(true)`, which reads `$` with a lookahead, as in `(..)(?!$)`. That tier builds the pattern twice and runs the lookahead form only on a haystack that ends in a terminator. So `(..)(?!$)` costs the same as the plain pattern on a line without one. A multi-line `$` always fails, because Java's also holds before `\r`, U+0085, U+2028 and U+2029.

`java_dot` rewrites each `.` in the parsed pattern once at build time, and a `.` sends a pattern to the regex tier with or without it. The regex tiers read the flags it sits under from the parser. The backtracking tier reads them from the pattern's text, which fails with `BuildError::Dialect` in verbose mode. `java_empty_matches` runs each search from where Java's would start, and covers `find_iter`, `captures_iter`, the replaces and the splits. A `StrMatcherSet` keeps a pattern that can match empty out of its shared automaton.

Under `Dialect::Java`, Java still differs in two places:

- `split` gives the pieces between the matches. Java's `split` also drops the leading empty piece an empty match at the start makes, and with no limit the trailing empty pieces.
- Java counts UTF-16 units, so after an empty match before a character outside the Basic Multilingual Plane (BMP) it may search between the character's two halves. Here the search steps over the whole character.

## PCRE2 regexes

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

It rejects, by name:

- `\G`, `\K`, `\X`, `\C`, `\N{...}`, `(*VERB)`, recursion and subroutine calls, conditionals, branch reset `(?|`, the flags `(?J)`, `(?U)`, `(?n)` and `(?xx)`, and `\u`, `\U`, `\l`, `\L` and `\F`, which PCRE2 rejects.
- `{,m}` and `{ n }`, which PCRE2 reads as an interval only from version 10.43, and a `\x` with no digits. <!-- doclint-disable-line DOC-AGE-1 -->
- a class range whose end is `\d` or `[:alpha:]`, a `-` after a class, a range backwards, `[[.a.]]` and `[[=a=]]`.
- `[:name:]`, `[.x.]` and `[=x=]` outside a class.
- `\1` to `\9` before their group closes, and two or more digits, which PCRE2 reads as a backreference or an octal character by how many groups follow.
- a backreference under `(?i)`, which the backtracking tier compares as written.
- one of those repeats before a lookbehind's end or a possessive group, or ending a group PCRE2 copies for a count such as `{2}` or `{1,3}`, where PCRE2 reads each copy apart. A repeat before such a group reads as PCRE2's does.
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch. PCRE2 retries at the same place for a longer match after an empty one, and the search here moves on a character.

An empty match may follow a match and the search after an empty match resumes one character on, as `Dialect::Java` iterates. `(?m)^` skips the end of a haystack that ends in a newline, as PCRE2's does.

## JavaScript regexes

- `\d` `\w`, `\s` - ASCII digits and word characters, and JavaScript's own white space, which includes U+FEFF and leaves out U+0085. `\w` under both `i` and `u` also takes U+017F and U+212A
- `.` - any character but `\n`, `\r`, U+2028 and U+2029, or any character under `s`
- `$`, `^` - the end and the start. Under `m` they also hold at `\n`, `\r`, U+2028 and U+2029
- `i` without `u` - `Canonicalize` as JavaScript runs it: a character folds with those that share its upper case, and `k` doesn't match the Kelvin sign
- `i` with `u` - Unicode simple case folding
- `\u{...}`, `\p{Lu}`, `\p{Script=Greek}`, `\p{ASCII}` - with `u` only, as general categories (short and long names), scripts, and a few binary properties
- `[^]`, `[]` - any character, and none
- lookaround, `\1`, `\k<name>`, `^` or `$` under `m` - the backtracking tier with `backtracking(true)`

A search resumes where the last match ended, as `lastIndex` leaves it, so an empty match may sit right after a match and at the end of the haystack. After an empty match it moves on one character.

Without `u`, JavaScript reads a character outside the BMP as two units, and `strmatch` reads it as one, as `u` does. `/^.$/` matches such a character here and not in JavaScript, and `/^..$/` the reverse. The two agree on a haystack with none, and no flag changes that here.

It rejects, by name:

- legacy octal escapes, unknown letter escapes and `\k` with no named group.
- an interval with its bounds backwards or past 1000, and a lone `{` under `u`.
- a group that can match empty and repeats a varying number of times past one. A fixed count such as `{2}` reads. JavaScript rejects an iteration that matches nothing and backtracks into a longer one, which the regex engines don't.
- an optional group that tries empty before a longer match, such as `(?:|a)?`.
- a capture that an iteration of its repeat may leave unset, and an optional group with a capture that can match empty, such as `(a*)?`. JavaScript clears a group's captures at each iteration, and the regex engines keep the last one.
- a capture inside a lookaround inside a repeat, unless the pattern has no backreference and the lookaround is a `(?!...)`, or a `(?=...)` that holds no other lookaround and always sets the capture.
- a group that holds a capture and repeats zero times (`{0}`).
- a quantifier after an anchor or lookaround, a class range ending in `\d`, a `-` after a class, the modifiers `(?i:...)` and a group name used twice.
- a backreference inside a lookbehind, one under `i`, and a capture group inside a lookbehind. Any other backreference is read only when its group has always taken part by then, since JavaScript matches the empty string for one that hasn't and the backtracking tier fails.
- `\b` or `\B` under both `i` and `u`, as JavaScript then counts U+017F and U+212A as word characters.
- `\u` surrogates other than a pair under `u`, and without `u` a character outside the BMP before a quantifier or in a class.

## Python regexes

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

After an empty match the search moves on one character. CPython first looks for a non-empty match at the same place, so grippo rejects the patterns where the two differ, as listed below.

It rejects, by name:

- what CPython rejects: the `L` flag on a str pattern, a flag group in the middle of the pattern or one that turns a flag off with no colon, `a` and `u` together, a lookbehind of more than one width, a backreference to a group that isn't closed, a name used twice, a repeat of a repeat, `\8` and `\9` in a class, an octal past `\377` and a range backwards.
- what CPython reads and this doesn't: a backreference in a lookbehind, conditionals `(?(1)a|b)`, `\N{name}`, `a` or `u` inside a scoped group, and a backreference under `i` (CPython compares by case folding, the backtracking tier as written).
- a pattern that can match empty, with a lazy repeat or an empty branch before another branch, where CPython's retry at the same place would find a longer match.
