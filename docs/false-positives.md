# False-positive estimates

Each grok field and each parser `format::stock()` returns has an estimate of how often its match is wrong. The estimates come from our corpus, so measure on yours. The number runs the other way from a confidence score: higher is worse.

| Module | Source | Entry point |
| --- | --- | --- |
| `grippo::fp` | `crates/grippo/src/sub/core/fp.rs` | `of(name)`, `of_in(kind, name)`, `all()` |

<!-- fp:summary:begin -->
27 of 69 figures are counted, 0 worked, 42 judged.
<!-- fp:summary:end -->

`fp::of("field.IPV4")` gives the estimate of a check by name, and `None` for a name with no row. `Parser::fp_estimate` gives `None` for a parser whose settings aren't the stock ones. `Display` prints an estimate as one line.

## Reading a figure

A figure N says that of 100 things a check accepts on our reference mix, at most about N aren't the thing it names. A counted figure is an upper bound, so a check with no wrong values counted still reads above 0. The figure belongs to the check and was fixed when the check was counted. It's no confidence in one match.

A figure is a share of matches, so it moves with how common the true thing is. Fields and formats use an even mix: every labelled kind weighs the same, however many items the corpus holds of it.

A figure is found one of four ways:

- A labelled figure is counted over values the corpus labels with what they are, such as a Zeek `#types` row. A take of another label is wrong.
- A reviewed figure comes from a reviewer who judges every match in up to 50 records, reading each record whole.
- A worked figure is set from the check's own arithmetic, such as the chance a wrong number passes a checksum.
- A judged figure is set by judgement, with the reason in the note. A scanner that names a character class, such as `GREEDYDATA`, is 100.

A check relies on one or more of four bases:

- Checksum: a check digit, as [Luhn](scrub.md#how-a-find-is-confirmed).
- Format: a form other text rarely takes, as a dotted quad or the prefix `sk-ant-api03`.
- Keyword: a word near the value, as `card`.
- Entropy: how random the value reads.

A character class relies on none.

## Bounds

A counted figure is an exact one-sided 95% upper bound (Clopper-Pearson), rounded up, and the note gives the point. A worked or judged row has no count, and a label with fewer than 30 values is left out. Counts read the committed corpus only.

The even-mix figure bounds each of its k labels at 5%/k. It takes the wrong labels from above and the named labels from below, then combines them by the mix, so all hold together.

A judged row carries inputs it must take and inputs it must not, and the test runs them.

## The tables

The corpus a count ran on has an id: the tiers counted and a sha256 of every file in them. The line above each counted table shows its first 8 hex digits, and [Corpora](#corpora) the whole id.

The date each figure was fixed is in the `.tsv` files under `crates/grippo/src/sub/core/fp/`, and an estimate prints it.

### Field scanners

The estimate for each grok field, on a scale of 0 to 100.

<!-- fp:field:begin -->
Counted over corpus `t1@2b9bbd25`:

| Check | Estimate | Found by | Wrong of counted | Note |
| --- | ---: | --- | --- | --- |
| `field.INT` | 11 | labelled, format | 17 of 76,855 | point 1, most wrong on `string` values |
| `field.NUMBER` | 10 | labelled, format | 30 of 76,916 | point 1, most wrong on `string` values |
| `field.POSINT` | 10 | labelled, format | 13 of 75,412 | point 1, most wrong on `string` values |
| `field.NONNEGINT` | 11 | labelled, format | 17 of 76,855 | point 1, most wrong on `string` values |
| `field.PORT` | 77 | labelled, format | 76,511 of 76,855 | point 73, most wrong on `count` values |
| `field.IPV4` | 29 | labelled, format | 2 of 20,718 | point 0, most wrong on `string` values |
| `field.IPV6` | 24 | labelled, format | 0 of 42 | point 0 |
| `field.IP` | 13 | labelled, format | 2 of 20,760 | point 0, most wrong on `string` values |
| `field.HOSTNAME` | 91 | labelled, format | 140,218 of 157,947 | point 91, most wrong on `addr4` values |
| `field.IPORHOST` | 76 | labelled, format | 119,502 of 157,989 | point 75, most wrong on `bool` values |
| `field.HTTPDATE` | 29 | labelled, format | 0 of 38,114 | point 0 |
| `field.BASE10NUM` | 10 | labelled, format | 30 of 76,916 | point 1, most wrong on `string` values |
| `field.URIPATH` | 29 | labelled, format | 0 of 37,988 | point 0 |

Set without a count, each for the reason given:

<details><summary>The field estimates set without a count</summary>

| Check | Estimate | Found by | Why |
| --- | ---: | --- | --- |
| `field.GREEDYDATA` | 100 | judged | names a character class, so a match says nothing of what the value is |
| `field.NOTSPACE` | 100 | judged | names a character class, so a match says nothing of what the value is |
| `field.SPACE` | 100 | judged | names a character class, so a match says nothing of what the value is |
| `field.WORD` | 100 | judged | names a character class, so a match says nothing of what the value is |
| `field.USERNAME` | 90 | judged, format | a run of letters, digits, `.`, `_` and `-` |
| `field.URIPROTO` | 90 | judged, format | a letter, then one or more letters, digits, `+`, `-` or `.` |
| `field.MAC` | 1 | judged, format | six hex pairs joined by `:` or `-`, or three hex quads joined by dots, a form little else takes |
| `field.UUID` | 1 | judged, format | five hex groups of 8, 4, 4, 4 and 12, a form little else takes |
| `field.QUOTEDSTRING` | 100 | judged | names a character class, so a match says nothing of what the value is |
| `field.LOGLEVEL` | 20 | judged, format | a word starting with a level name in any case, as `ERROR`, `Warn` or `errorless` |
| `field.MONTH` | 10 | judged, format | a capitalised month name or its first 3 letters, so `Mar` in `Mark` |
| `field.MONTHDAY` | 95 | judged, format | any 1 or 2 digits |
| `field.YEAR` | 90 | judged, format | any 4 digits, else any 2 |
| `field.HOUR` | 95 | judged, format | 1 or 2 digits up to 23 at the front of any number, so `2` from `24` and `12` from `123` |
| `field.MINUTE` | 90 | judged, format | 2 digits from 00 to 59 |
| `field.SECOND` | 90 | judged, format | 1 or 2 digits up to 59 and an optional fraction after `:`, `.` or `,`, so `6` from `60` |
| `field.TIME` | 10 | judged, format | 1 or 2 digits, a colon and 2 digits, then optional seconds and a fraction, with no range check |
| `field.ISO8601_TIMEZONE` | 30 | judged, format | `Z`, or a sign, an hour of 1 or 2 digits up to 23, an optional colon and minutes from 00 to 59 |
| `field.TIMESTAMP_ISO8601` | 1 | judged, format | a date, `T` or a space, and a clock |
| `field.SYSLOGTIMESTAMP` | 1 | judged, format | a month name, a day and a clock |
| `field.BASE16NUM` | 90 | judged, format | a run of hex digits, so every decimal integer, words such as `face`, and `3` from `3.14`, after an optional sign, and an optional `0x` |
| `field.URIPARAM` | 10 | judged, format | a `?` then URI characters |
| `field.UNIXPATH` | 30 | judged, format | slash-led segments of letters, digits and `_%!$@:.,+~-`, ending at `?`, `#`, `=` or a space, and left to the regex at a byte past ASCII |
| `field.WINPATH` | 20 | judged, format | letters and a colon, or a backslash, then segments, each a backslash and any characters but `\`, `?` and `*` |
| `field.JAVACLASS` | 95 | judged, format | dotted identifiers of ASCII letters, digits, `$` and `_`, not led by a digit |
| `field.EMAILLOCALPART` | 95 | judged, format | dot-separated runs of letters, digits and the 19 symbols of RFC 5322 `atext`, the first at most 64 long, each after at most 62, any number of runs |
| `field.EMAILADDRESS` | 5 | judged, format | an EMAILLOCALPART, an at sign and a HOSTNAME |

</details>
<!-- fp:field:end -->

### Parsers

The estimate for each parser, on a scale of 0 to 100.

<!-- fp:parser:begin -->
Counted over corpus `t1@2b9bbd25`:

| Check | Estimate | Found by | Wrong of counted | Note |
| --- | ---: | --- | --- | --- |
| `parser.beats` | 33 | labelled, format | 0 of 932 | point 0 |
| `parser.cef` | 35 | labelled, format | 0 of 41 | point 0 |
| `parser.cri` | 86 | labelled, format | 0 of 17 | point 0 |
| `parser.hec` | 33 | labelled, format | 0 of 770 | point 0 |
| `parser.kv` | 86 | labelled, format | 11,613 of 11,716 | point 83, most wrong on `xml` lines |
| `parser.ndjson` | 13 | labelled, format | 0 of 1,806 | point 0 |
| `parser.syslog` | 38 | labelled, format | 2 of 1,125 | point 4, most wrong on `cef` lines |
| `parser.syslog_nopri` | 50 | labelled, format | 35 of 1,182 | point 24, most wrong on `cri` lines |
| `parser.xml` | 34 | labelled, format | 0 of 4,022 | point 0 |

Set without a count, each for the reason given:

<!-- doclint-disable-start DOC-AGE-1 -->
| Check | Estimate | Found by | Why |
| --- | ---: | --- | --- |
| `parser.gelf` | 5 | judged, format | any JSON object with `version`, `short_message` and a `host` string with something in it |
| `parser.leef` | 1 | judged, format | a line starting `LEEF:` with five `\|`-ended header fields, and at version 2.0, attributes or a separator field after them |
| `parser.base64` | 100 | judged, format | under the table |
| `parser.base64url` | 100 | judged, format | decodes the URL-safe base64 alphabet |
| `parser.hex` | 100 | judged, format | decodes any even run of hex digits |
| `parser.gzip` | 1 | judged, format | under the table |
| `parser.zlib` | 5 | judged, format | a 2-byte header whose check bits hold, a deflate stream that decodes whole with nothing after it, and an Adler-32 that must match |
| `parser.zstd` | 1 | judged, format | the 4-byte magic, frames that decode whole with nothing after them, and the content checksum checked where a frame carries one |
| `parser.snappy` | 1 | judged, format | under the table |
| `parser.snappy_raw` | 50 | judged, format | a length then raw blocks that must decode to exactly that length, with no magic number or checksum, so a changed literal still decodes |
| `parser.utf8` | 100 | judged, format | takes any bytes, invalid UTF-8 included, up to a cap on the decoded output |
| `parser.utf16le` | 100 | judged, format | takes any run of bytes, an odd one included, up to a cap on the decoded output |
| `parser.utf16be` | 100 | judged, format | takes any run of bytes, an odd one included, up to a cap on the decoded output |
| `parser.charset:windows-1252` | 100 | judged, format | takes any bytes of the code page up to a cap on the decoded output |
| `parser.rsyslog` | 100 | judged, format | unescapes any text up to a cap on the decoded output |
<!-- doclint-disable-end -->

`parser.base64`: decodes the base64 alphabet, so a match says nothing of what the bytes were, with padding optional or partial, but not a lone trailing symbol, or bits left over in the last symbol.

`parser.gzip`: one or more gzip members, each opening with the 3-byte magic, each a deflate stream that decodes whole, with nothing after the last, and a CRC-32 and length that must match.

`parser.snappy`: the 10-byte stream identifier, which alone is a whole stream, data chunks whose CRC-32C must match, padding and skippable chunks with their payload unchecked, and every chunk as long as its length says.
<!-- fp:parser:end -->

### What auto picks

The estimate for the parser `auto` picks, counted whole.

<!-- fp:auto:begin -->
Counted over corpus `t1@2b9bbd25`:

| Check | Estimate | Found by | Wrong of counted | Note |
| --- | ---: | --- | --- | --- |
| `auto.cef` | 35 | labelled, format | 0 of 41 | point 0 |
| `auto.cri` | 86 | labelled, format | 0 of 17 | point 0 |
| `auto.ndjson` | 13 | labelled, format | 0 of 1,806 | point 0 |
| `auto.syslog` | 38 | labelled, format | 2 of 1,125 | point 4, most wrong on `cef` lines |
| `auto.xml` | 34 | labelled, format | 0 of 4,022 | point 0 |
<!-- fp:auto:end -->

### What each parser accepts

The share of each labelled format's lines that each stock format parser accepts, beside the share its signature claims. Decoders are left out.

<!-- fp:confusion:begin -->
A pair that isn't listed is 0 in both columns, rounded. No pair of `gelf` or `leef` is listed.

<details><summary>What each parser accepts of each format</summary>

| Parser on format | Accepted % | Claimed % |
| --- | ---: | ---: |
| `beats` on `beats` | 100 | 100 |
| `cef` on `cef` | 89 | 89 |
| `cri` on `cri` | 16 | 35 |
| `hec` on `hec` | 100 | 100 |
| `kv` on `access` | 11 | 100 |
| `kv` on `alb` | 100 | 100 |
| `kv` on `beats` | 61 | 100 |
| `kv` on `cef` | 96 | 100 |
| `kv` on `cri` | 2 | 100 |
| `kv` on `csv` | 2 | 100 |
| `kv` on `hec` | 73 | 100 |
| `kv` on `kv` | 100 | 100 |
| `kv` on `ndjson` | 10 | 100 |
| `kv` on `prometheus` | 79 | 100 |
| `kv` on `s3` | 0 | 100 |
| `kv` on `syslog` | 27 | 100 |
| `kv` on `text` | 28 | 100 |
| `kv` on `vpc-flow` | 0 | 100 |
| `kv` on `w3c` | 13 | 100 |
| `kv` on `xml` | 98 | 100 |
| `kv` on `zeek` | 11 | 100 |
| `ndjson` on `beats` | 100 | 100 |
| `ndjson` on `hec` | 100 | 100 |
| `ndjson` on `ndjson` | 99 | 100 |
| `syslog` on `cef` | 4 | 4 |
| `syslog` on `syslog` | 97 | 97 |
| `syslog_nopri` on `access` | 0 | 100 |
| `syslog_nopri` on `alb` | 0 | 100 |
| `syslog_nopri` on `beats` | 0 | 100 |
| `syslog_nopri` on `cef` | 9 | 100 |
| `syslog_nopri` on `cri` | 21 | 100 |
| `syslog_nopri` on `csv` | 1 | 100 |
| `syslog_nopri` on `hec` | 0 | 100 |
| `syslog_nopri` on `kv` | 0 | 100 |
| `syslog_nopri` on `ndjson` | 0 | 100 |
| `syslog_nopri` on `prometheus` | 0 | 100 |
| `syslog_nopri` on `s3` | 0 | 100 |
| `syslog_nopri` on `syslog` | 99 | 100 |
| `syslog_nopri` on `text` | 0 | 100 |
| `syslog_nopri` on `vpc-flow` | 0 | 100 |
| `syslog_nopri` on `w3c` | 100 | 100 |
| `syslog_nopri` on `xml` | 0 | 100 |
| `syslog_nopri` on `zeek` | 0 | 100 |
| `xml` on `text` | 0 | 2 |
| `xml` on `xml` | 97 | 97 |

</details>
<!-- fp:confusion:end -->

### Scrub rules

<!-- fp:scrub:begin -->
No scrub check has an estimate.
<!-- fp:scrub:end -->

### Corpora

The data each count ran on, by id and record count.

<!-- fp:corpora:begin -->
| Corpus | Records | Note |
| --- | ---: | --- |
| `t1@2b9bbd25903d5438a1c38bb7f4d470583872171978ca48c8189e937edfbca019` | 93,588 | the committed tier |
<!-- fp:corpora:end -->

See [scrub](scrub.md) for what the scrub layers find.
