# False-positive estimates

These are estimates from our corpus and experience. Your data will differ, so measure on yours. The number runs the other way from a confidence score: higher is worse.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::fp` | none | `crates/grippo/src/sub/core/fp.rs` | `of(name)`, `of_in(kind, name)`, `all()` |

<!-- fp:summary:begin -->
27 of 69 figures are counted, 0 worked, 42 judged.
<!-- fp:summary:end -->

`fp::of("field.IPV4")` gives the estimate of a check by name, and `None` where there is none: a pattern of your own, a rule of yours, or a parser built from settings. `Display` prints the one line the tables below use.

## Reading a figure

Of 100 things a check accepts on our reference mix, about N aren't the thing it names. It belongs to the check and was fixed when the check was counted. It isn't a confidence in one match.

It is a share of matches, so it moves with how common the true thing is. Three conventions pin that:

- Fields and formats: an even mix. Every labelled kind weighs the same, however many items the corpus holds of it.
- Scrub rules for secrets, personal data and credential names: one true instance per 1,000 records, unless the corpus holds 30 or more reviewed true finds of the rule's own.
- A check gated by a keyword: one wrong candidate behind the keyword for each true one. A checksum that passes a share p of wrong numbers reads `100 x p / (1 + p)`. Its `/no-keyword` row is the same check without the keyword, which shows what the keyword buys.

A figure is found one of four ways:

- Labelled: counted over values the corpus labels with what they are, such as a Zeek `#types` row. A take of another label is wrong.
- Reviewed: a reviewer, named in the note, judges every match in up to 50 records, reading each record whole.
- Worked: set from the check's own arithmetic, such as the chance a wrong number passes a checksum.
- Judged: set by judgement, with the reason in the note. A scanner that names a character class, such as `GREEDYDATA`, is 100.

What a check relies on is its basis, any of four: checksum (a check digit, as Luhn), format (a form other text rarely takes, as a dotted quad or the prefix `sk-ant-api03`), keyword (a word near the value, as `card`), and entropy (how random the value reads). A character class relies on none.

## Bounds and freshness

A counted figure is an exact one-sided 95% upper bound (Clopper-Pearson), rounded up, and the note gives the point. Each bound sits past the root its float search finds by 1e-9 of the nearer of p and 1 - p, and one float more, which outruns the search's float error and moves no printed figure. A worked or judged row has no count, and a label with fewer than 30 values is left out. Counts read the committed corpus only.

The even-mix score bounds each of its k labels at 5%/k and sums them, so all hold together and a field with 0 wrong reads 26 to 45, not near 0. A tighter bound on the mix as a whole is 0.5.0 work.

Each lane's test counts the committed corpus again, rebuilds every published row from that count, and fails when a row, a count, or the digest of what a check does has moved. That digest covers what it takes of the corpus and what it matches of a fixed probe set: random strings, corpus values cut short, and values set in context, a field's probes scanned from their start and after a space, `=`, a quote, a letter and a digit. A judged row carries evidence on both sides of each claim, inputs it must take and inputs it must not, which the test runs. A sampled record with a match no one has judged stops the count. A write stopped between a table and its counts fails the test: the counts file names a hash of both files, and the recount checks the counts.

## The tables

Field scanners:

<!-- fp:field:begin -->
| Check | Estimate | Method | Basis | Wrong of counted | Corpus | Date | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `field.GREEDYDATA` | 100 | judged | | | | 2026-12-15 | names a character class, so a match says nothing of what the value is |
| `field.NOTSPACE` | 100 | judged | | | | 2026-12-15 | names a character class, so a match says nothing of what the value is |
| `field.SPACE` | 100 | judged | | | | 2026-12-15 | names a character class, so a match says nothing of what the value is |
| `field.WORD` | 100 | judged | | | | 2026-12-15 | names a character class, so a match says nothing of what the value is |
| `field.INT` | 12 | labelled | format | 18 of 59,068 | t1@d55e72d9 | 2026-12-15 | point 1, most wrong on `string` values |
| `field.NUMBER` | 12 | labelled | format | 31 of 59,129 | t1@d55e72d9 | 2026-12-15 | point 2, most wrong on `string` values |
| `field.POSINT` | 12 | labelled | format | 14 of 57,625 | t1@d55e72d9 | 2026-12-15 | point 1, most wrong on `string` values |
| `field.NONNEGINT` | 12 | labelled | format | 18 of 59,068 | t1@d55e72d9 | 2026-12-15 | point 1, most wrong on `string` values |
| `field.PORT` | 74 | labelled | format | 58,724 of 59,068 | t1@d55e72d9 | 2026-12-15 | point 69, most wrong on `status` values |
| `field.USERNAME` | 90 | judged | format | | | 2026-12-15 | a run of letters, digits, `.`, `_` and `-` |
| `field.IPV4` | 30 | labelled | format | 2 of 2,931 | t1@d55e72d9 | 2026-12-15 | point 0, most wrong on `string` values |
| `field.IPV6` | 26 | labelled | format | 0 of 42 | t1@d55e72d9 | 2026-12-15 | point 0 |
| `field.IP` | 14 | labelled | format | 2 of 2,973 | t1@d55e72d9 | 2026-12-15 | point 0, most wrong on `string` values |
| `field.HOSTNAME` | 96 | labelled | format | 86,857 of 104,586 | t1@d55e72d9 | 2026-12-15 | point 95, most wrong on `addr4` values |
| `field.IPORHOST` | 79 | labelled | format | 83,928 of 104,628 | t1@d55e72d9 | 2026-12-15 | point 78, most wrong on `bool` values |
| `field.URIPROTO` | 90 | judged | format | | | 2026-12-15 | a letter, then one or more letters, digits, `+`, `-` or `.` |
| `field.MAC` | 1 | judged | format | | | 2026-12-15 | six hex pairs joined by `:` or `-`, or three hex quads joined by dots, a form little else takes |
| `field.UUID` | 1 | judged | format | | | 2026-12-15 | five hex groups of 8, 4, 4, 4 and 12, a form little else takes |
| `field.QUOTEDSTRING` | 100 | judged | | | | 2026-12-15 | names a character class, so a match says nothing of what the value is |
| `field.LOGLEVEL` | 20 | judged | format | | | 2026-12-15 | a word starting with a level name in any case, as `ERROR`, `Warn` or `errorless` |
| `field.MONTH` | 10 | judged | format | | | 2026-12-15 | a capitalised month name or its first 3 letters, so `Mar` in `Mark` |
| `field.MONTHDAY` | 95 | judged | format | | | 2026-12-15 | any 1 or 2 digits |
| `field.YEAR` | 90 | judged | format | | | 2026-12-15 | any 4 digits, else any 2 |
| `field.HOUR` | 95 | judged | format | | | 2026-12-15 | 1 or 2 digits up to 23 at the front of any number, so `2` from `24` and `12` from `123` |
| `field.MINUTE` | 90 | judged | format | | | 2026-12-15 | 2 digits from 00 to 59 |
| `field.SECOND` | 90 | judged | format | | | 2026-12-15 | 1 or 2 digits up to 59 and an optional fraction after `:`, `.` or `,`, so `6` from `60` |
| `field.TIME` | 10 | judged | format | | | 2026-12-15 | 1 or 2 digits, a colon and 2 digits, then optional seconds and a fraction, with no range check |
| `field.ISO8601_TIMEZONE` | 30 | judged | format | | | 2026-12-15 | `Z`, or a sign, an hour of 1 or 2 digits up to 23, an optional colon and minutes from 00 to 59 |
| `field.TIMESTAMP_ISO8601` | 1 | judged | format | | | 2026-12-15 | a date, `T` or a space, and a clock |
| `field.SYSLOGTIMESTAMP` | 1 | judged | format | | | 2026-12-15 | a month name, a day and a clock |
| `field.HTTPDATE` | 45 | labelled | format | 0 of 20,327 | t1@d55e72d9 | 2026-12-15 | point 0 |
| `field.BASE10NUM` | 12 | labelled | format | 31 of 59,129 | t1@d55e72d9 | 2026-12-15 | point 2, most wrong on `string` values |
| `field.BASE16NUM` | 90 | judged | format | | | 2026-12-15 | a run of hex digits, so every decimal integer, words such as `face`, and `3` from `3.14`, after an optional sign, and an optional `0x` |
| `field.URIPATH` | 30 | labelled | format | 0 of 20,260 | t1@d55e72d9 | 2026-12-15 | point 0 |
| `field.URIPARAM` | 10 | judged | format | | | 2026-12-15 | a `?` then URI characters |
| `field.UNIXPATH` | 30 | judged | format | | | 2026-12-15 | slash-led segments of letters, digits and `_%!$@:.,+~-`, ending at `?`, `#`, `=` or a space, and left to the regex at a byte past ASCII |
| `field.WINPATH` | 20 | judged | format | | | 2026-12-15 | letters and a colon, or a backslash, then segments, each a backslash and any characters but `\`, `?` and `*` |
| `field.JAVACLASS` | 95 | judged | format | | | 2026-12-15 | dotted identifiers of ASCII letters, digits, `$` and `_`, not led by a digit |
| `field.EMAILLOCALPART` | 95 | judged | format | | | 2026-12-15 | dot-separated runs of letters, digits and the 19 symbols of RFC 5322 `atext`, the first at most 64 long, each after at most 62, any number of runs |
| `field.EMAILADDRESS` | 5 | judged | format | | | 2026-12-15 | an EMAILLOCALPART, an at sign and a HOSTNAME |
<!-- fp:field:end -->

Parsers:

<!-- fp:parser:begin -->
| Check | Estimate | Method | Basis | Wrong of counted | Corpus | Date | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `parser.beats` | 33 | labelled | format | 0 of 932 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.cef` | 35 | labelled | format | 0 of 41 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.cri` | 86 | labelled | format | 0 of 17 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.gelf` | 5 | judged | format | | | 2026-12-11 | any JSON object with `version`, `short_message` and a `host` string with something in it |
| `parser.hec` | 33 | labelled | format | 0 of 770 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.kv` | 86 | labelled | format | 11,613 of 11,716 | t1@d55e72d9 | 2026-12-11 | point 83, most wrong on `xml` lines |
| `parser.leef` | 1 | judged | format | | | 2026-12-11 | a line starting `LEEF:` with five `\|`-ended header fields, and at version 2.0, attributes or a separator field after them |
| `parser.ndjson` | 13 | labelled | format | 0 of 1,806 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.syslog` | 38 | labelled | format | 2 of 1,125 | t1@d55e72d9 | 2026-12-11 | point 4, most wrong on `cef` lines |
| `parser.syslog_nopri` | 50 | labelled | format | 35 of 1,182 | t1@d55e72d9 | 2026-12-11 | point 24, most wrong on `cri` lines |
| `parser.xml` | 34 | labelled | format | 0 of 4,022 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `parser.base64` | 100 | judged | format | | | 2026-12-11 | decodes the base64 alphabet, so a match says nothing of what the bytes were, with padding optional or partial, but not a lone trailing symbol, or bits left over in the last symbol |
| `parser.base64url` | 100 | judged | format | | | 2026-12-11 | decodes the URL-safe base64 alphabet |
| `parser.hex` | 100 | judged | format | | | 2026-12-11 | decodes any even run of hex digits |
| `parser.gzip` | 1 | judged | format | | | 2026-12-11 | one or more gzip members, each opening with the 3-byte magic, each a deflate stream that decodes whole, with nothing after the last, and a CRC-32 and length that must match |
| `parser.zlib` | 5 | judged | format | | | 2026-12-11 | a 2-byte header whose check bits hold, a deflate stream that decodes whole with nothing after it, and an Adler-32 that must match |
| `parser.zstd` | 1 | judged | format | | | 2026-12-11 | the 4-byte magic, frames that decode whole with nothing after them, and the content checksum checked where a frame carries one |
| `parser.snappy` | 1 | judged | format | | | 2026-12-11 | the 10-byte stream identifier, which alone is a whole stream, data chunks whose CRC-32C must match, padding and skippable chunks with their payload unchecked, and every chunk as long as its length says |
| `parser.snappy_raw` | 50 | judged | format | | | 2026-12-11 | a length then raw blocks that must decode to exactly that length, with no magic number or checksum, so a changed literal still decodes |
| `parser.utf8` | 100 | judged | format | | | 2026-12-11 | takes any bytes, invalid UTF-8 included, up to a cap on the decoded output |
| `parser.utf16le` | 100 | judged | format | | | 2026-12-11 | takes any run of bytes, an odd one included, up to a cap on the decoded output |
| `parser.utf16be` | 100 | judged | format | | | 2026-12-11 | takes any run of bytes, an odd one included, up to a cap on the decoded output |
| `parser.charset:windows-1252` | 100 | judged | format | | | 2026-12-11 | takes any bytes of the code page up to a cap on the decoded output |
| `parser.rsyslog` | 100 | judged | format | | | 2026-12-11 | unescapes any text up to a cap on the decoded output |
<!-- fp:parser:end -->

What `auto` picks, counted whole:

<!-- fp:auto:begin -->
| Check | Estimate | Method | Basis | Wrong of counted | Corpus | Date | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `auto.cef` | 35 | labelled | format | 0 of 41 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `auto.cri` | 86 | labelled | format | 0 of 17 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `auto.ndjson` | 13 | labelled | format | 0 of 1,806 | t1@d55e72d9 | 2026-12-11 | point 0 |
| `auto.syslog` | 38 | labelled | format | 2 of 1,125 | t1@d55e72d9 | 2026-12-11 | point 4, most wrong on `cef` lines |
| `auto.xml` | 34 | labelled | format | 0 of 4,022 | t1@d55e72d9 | 2026-12-11 | point 0 |
<!-- fp:auto:end -->

What each stock parser accepts of each labelled format, as a share of that format's lines, with its signature's claim in brackets:

<!-- fp:confusion:begin -->
| Parser | access | alb | beats | cef | cri | csv | hec | kv | ndjson | prometheus | s3 | syslog | text | vpc-flow | w3c | xml | zeek |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `beats` | 0 (0) | 0 (0) | 100 (100) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `cef` | 0 (0) | 0 (0) | 0 (0) | 89 (89) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `cri` | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 16 (35) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `gelf` | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `hec` | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 100 (100) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `kv` | 11 (100) | 100 (100) | 61 (100) | 96 (100) | 2 (100) | 2 (100) | 73 (100) | 100 (100) | 10 (100) | 79 (100) | 0 (100) | 27 (100) | 28 (100) | 0 (100) | 13 (100) | 98 (100) | 11 (100) |
| `leef` | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `ndjson` | 0 (0) | 0 (0) | 100 (100) | 0 (0) | 0 (0) | 0 (0) | 100 (100) | 0 (0) | 99 (100) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `syslog` | 0 (0) | 0 (0) | 0 (0) | 4 (4) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 97 (97) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| `syslog_nopri` | 0 (100) | 0 (100) | 0 (100) | 9 (100) | 21 (100) | 1 (100) | 0 (100) | 0 (100) | 0 (100) | 0 (100) | 0 (100) | 99 (100) | 0 (100) | 0 (100) | 100 (100) | 0 (100) | 0 (100) |
| `xml` | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (2) | 0 (0) | 0 (0) | 97 (97) | 0 (0) |
<!-- fp:confusion:end -->

Scrub rules:

<!-- fp:scrub:begin -->
| Check | Estimate | Method | Basis | Wrong of counted | Corpus | Date | Note |
| --- | --- | --- | --- | --- | --- | --- | --- |
<!-- fp:scrub:end -->

The corpora the counts ran on. An id is the tiers counted and the sha256 of every file of those tiers: its path, unit, format, tags, header lines and bytes. So a count names the exact data it ran on, and the tables show the first 8 hex digits. A count refuses a tier the cache holds only part of.

<!-- fp:corpora:begin -->
| Corpus | Records | Note |
| --- | --- | --- |
| `t1@d55e72d9e4aed6c36b29d54ab728aeba0bb8d72412eeb628090db6e44f37fe16` | 90,378 | the committed tier |
<!-- fp:corpora:end -->
