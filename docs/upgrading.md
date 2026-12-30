# Upgrading

<!-- doc-age: history -->

## To 0.5.13

- The `grok` feature adds `grippo::grok_crate`: the grok crate's API, default patterns and answers. Change `use grok::Grok` to `use grippo::grok_crate::Grok`, except where another crate takes the type ([moving from the grok crate](grok-crate.md)).
- Python's `grippo.pygrok` has pygrok 1.0.0's `Grok`, default patterns and answers. Change `from pygrok import Grok` to `from grippo.pygrok import Grok`, and keep the `regex` package installed ([moving from pygrok](pygrok.md)).
- In Python, `from grippo import regex` runs common patterns of the `regex` package on grippo. Keep `regex` installed ([in place of `regex`](python.md#in-place-of-regex)).
- `field::Edge` has two more checks. A grok definition holding `(?<!\\)` runs on the native steps through `NoBackslashBefore`.
- `field::Edge::relaxed` leaves `(?:)` where it takes out a check that a quantifier follows, so `a(?![0-9])*b` no longer becomes `a*b`. `Edge::holds` takes a position past the end of the text.
- `grippo::grok_crate` returns `Error::RegexCompilationFailed` for a pattern it refuses, and the text says why.
- `GrokBuildError::Backtracking` is there without the `backtracking` feature.
- A grok line where a field could end in two places runs on the native steps when the first end works. It gave the same fields on the regex.
- An `aws_s3` line may have more than one space between its columns. A line that reads two ways is `Malformed` however many there are, and so is JSON that holds an S3 line.
- An error's text cuts a name over 64 bytes and ends it in `...`, and a message past 1 KB loses its middle. Take a long name from the error's field, which holds all of it. `grok_crate::Error` keeps the grok crate's text, a long name whole in it, and a matcher's build error quotes its whole pattern in Rust. The error of `xml::RecordSpec`'s `TryFrom<String>` is the text alone.
- In Python, `ResolveError.name`, `XmlError.label` and `Refusal.why` hold a long name whole. A plain `ValueError` or `TypeError` has only the cut text, and a `TypeError` for an argument of the wrong type can still print a type's name whole.
- In Python, the error for a repeated key names the key as well when its path is cut.
- In Python, `str()` of a `Refusal` or `ParseError` you build gives text whatever its fields hold.
- In Python, a `width` or `prefix_len` out of range is a `ValueError` at any size, where some were an `OverflowError`.
- In Python, `convert.to_bool` and `convert.to_ip` fail with the `kind` `not_boolean` or `not_ip` on an `int` past the digit limit, where it was `out_of_range`.
- In Python, `UaParser` rejects a JSON array, which it read as a table.
- A search of a `str` from a byte offset no longer returns a match that splits a character.
- A Java date pattern that reads one field twice refuses a text where the two values differ, as `yyyy-MM-dd yyyy` does `2023-01-01 2024`. A month or a day has to be the one the `D` day of the year is in, and an `h` agrees with an `H` on either half of the day. A zone name before another zone has to be a real one, the last of two names counts, and a day of the week isn't compared.
- A Java date pattern with `h`, no `a`, and an `H` or `k` reads the time. It read midnight.
- A Java date pattern reads each year by its own letters, so `yyyy y` takes `0023 23`, and a `u` beside a `y` is that year or the BC year of it.
- A Java date pattern with an offset and a region takes the offset, as java.time does. `ZZZZ` counts as a zone name there. `2026-11-01T01:30:00-05:00[America/New_York]` is 06:30Z, where it was 05:30Z.
- `iter(m)` on a match of `grippo.re` raises `TypeError`, as `re`'s does. It went through the groups in 0.5.12. Write `m.groups()`, with `m[0]` before it for the whole match.

## To 0.5.12

Scrub masks these, which show in 0.5.11:

- A credential in quotes after an auth scheme, under a key ending in an ASCII letter, digit, `-` or `_`, as in `X-Upstream: Basic "dXNlcjpwYXNz"`.
- A bearer token between three quotes with a space inside, as in `Bearer """a b"""`.
- Each line of [a here-string](windows.md#typographic-quotes-and-powershell-text) that is itself an argument of `ConvertTo-SecureString`. 0.5.11 masked its first.

## To 0.5.11

Work through these in order:

1. Build every grok parser, matcher and plan you run, as [some fail to build](#0511-what-fails-to-build).
2. Handle the [input that's rejected](#0511-input-thats-rejected).
3. Run your logs through scrub and compare with 0.5.10. Some [values are left](#0511-values-scrub-leaves) and others [masked](#0511-values-scrub-masks).
4. Check the answers that changed for [patterns](#0511-patterns-and-grok), [parsers](#0511-parsers-xml-and-json), [filters](#0511-filters), [layers and dates](#0511-layers-and-dates) and [Python](#0511-python).

The [last fixes](#0511-fixes-that-need-no-change) and [what's added](#added-in-0511) need nothing from you.

## 0.5.11: what fails to build

Each of these built on 0.5.10. Write what's beside it:

| You build | Instead |
| --- | --- |
| `a++a` under `Dialect::Oniguruma` | add it with `backtracking_pattern`, on the `backtracking` feature |
| `%{NUM}`, where another pattern defined `NUM` inline | define it in each, or in the library |
| `(?<n>a)(?<n>b)\k<n>` | give each group its own name |
| `[::]`, `[.a.]` or `[=a=]` outside a class, in a `Dialect::Pcre` matcher | `[:]`, `[.a]` or `[=a]`, as 0.5.10 read |
| `[[:x9:]]`, in a `Dialect::Pcre` matcher | `[\[:x9]\]`, as 0.5.10 read |
| `a(?#\)b` or `(?x)a#c\` with no line end, `Dialect::Python` | drop the `\` |
| `(?=(a))(?:\|\1)` or `(?=(a))\1??`, `Dialect::Pcre` or `Python` with backtracking | `(?=(a))(?:\1\|)` or `(?=(a))\1?`, which take the `a` where 0.5.10 matched empty |
| `a{1 ,2}`, `Dialect::Pcre` | `a{1,2}`, or `a\{1 ,2}` for the text |
| `(a)\g{-+1}`, `Dialect::Pcre` | `\g{-1}` |
| `(?a)(?u)` or `(?i-:a)`, `Dialect::Python` | keep one flag, or write `(?i:a)` |
| a line end inside `/source/`, `Dialect::JavaScript` | write `\n` |
| a `date_pattern` format ending in `%n`, `%t`, `%3.f` or `%-.f` | write `%.f` or `%.3f`, or drop the `%n` or `%t` |
| `%--Y`, `%999f`, `%-0Y` or `%00Y` in a `date_pattern` format | `%-Y`, `%f` or `%Y` |
| `[+-\d]` or `[+-\w]`, `Dialect::Oniguruma` | `[+\d-]` or `[+\w-]`, with the `-` last |
| a `compose` part that spells nothing, named or alone, such as `one_of([""])` or `literal("").named("x")` | drop the part |
| a user agent byte pattern such as `(?-u:\xC3)` | a text pattern |
| a `Signature` with `checked` and a literal, or with `checked` then `verify` and no literal | `verify` with a literal, `checked` with none |
| `ndjson > each:ndjson > cef` with a plan `fallback: syslog` | drop the last hop, which never ran |
| `settings` for `hec`, named only in `auto` | name `hec` in the chain or `candidates` |
| a `lenient` `hec` in `candidates`, or `register`ed over a parser `auto` detects | name it in the chain |
| `uri: {}` or `query: {}` in a plan's `settings` | drop the key, as neither takes settings |
| an nginx format holding `%{`, or an Apache `%t` with a condition | drop them from the format |
| an XML path of over 256 elements | shorten it. `XmlPath::parse` rejects it |
| a glob of 16 or more `{a/,b}` in a row, under `literal_separator(true)` and `literal_leading_dot(true)` | a glob for each, or fewer braces |

`%{NUM}` fails with `GrokError::Unknown` and the backreference with `GrokError::Backreference`, each inside `GrokBuildError::Expand`. The possessive one is `GrokBuildError::Possessive`. A plan's hop after `each` fails with `PlanError::NoBody`, and the `hec` settings with `PlanError::StraySettings`. A date format fails with `GrokError::Date`, and the empty part with `ComposeError::Shape`. The `lenient` one is `Undetectable`, as `PlanError` or `ResolveError`.

`grok:FW.prod` fails with `ResolveError::BadName`, where it gave `DottedInstance`.

## 0.5.11: input that's rejected

Rust calls that return an error where 0.5.10 gave an answer:

| Call and input | 0.5.10 gave |
| --- | --- |
| `find_below` for `k` in `{"x":"\ud800","k":2}` or in `{"k":2 "j":1}` | `2` |
| `Record::visit_keys`, and CEL `size()` and `in`, on an object holding `\ud800` or followed by more text | its keys |
| a read through `LayerPlan::over` of `[{"a":1}` | `MissingRoot` |
| `Layered::splice`, a layer replaced twice or beside an edit inside it | one of the two |
| `write_json`, a name 64 keys deep written twice | the text |
| `json_pointer` `/items` on `{"items":[1,]}` | a value |
| `json_pointer` `/a` on `{"a":truefalse}` | `truefalse` |
| `octet_counted` with `max_bytes: 4`, a stream of `12345` | the 5 bytes as a record |
| `frames`, its `tokio` twin and `StreamCodec` with `msgpack` or `octet_counted` and an `encoding` other than `utf8` | records of the decoded text |
| `unwrap_strings` on a key with a bad escape, a control character or bad UTF-8 | the record, unwrapped |
| `repeated_key` on `{"x":tru}` | `None` |
| `KeyIndex::read_tail_first` for over 64 names, with a fault at the record's start | the members |
| `EpochUnit::WebKit` reading `1e-19` | 0 |
| `ZoneNames::zone(b"UTC+19")` | 19 hours west |
| `Path::from_pointer("/99999999999999999999")?.to_steps()`, which gives `None` | a key |
| `ZoneNames::zone` with `UTC+5:30`, `GMT-19` or `utc+19` | the offset with its sign turned round |
| a `%G %m-%d` time format with a `TimeDefaults` year, on `2020 03-01` | 1 March of that year |
| `names` on `x == b'\q'` or `x == b'\u0041'` | `Ok` |
| `XmlConfig::check` on a `carry` path `/a//c` or `no/slash`, or an empty `RecordSpec::Path` | `Ok` |
| an XML element named as the key of text or of an attribute, such as `<#text>` or `<@x>` | an element, or one key twice |

Each of these is rejected too:

- `find_below` given more keys than `find` reads, and `Layered::splice` into a layer that never opened or was read from a repeated field.
- UTF-16 XML that doesn't decode (`XmlError::Malformed`, was `Encoding`), a chunk after `finish` or after an error (`XmlError::Finished`), a reference to U+FFFE in an attribute and, to `record::Xml`, a form feed in the XML declaration.
- `record::Xml::splice_text` at a place from another document, and a non-ASCII comment or instruction in a US-ASCII, ISO-8859-1 or windows-1252 document.
- A `json_seq` text with no RS before it, a `base64` or `hex` bad byte before the cap (was `Limit`), and `truefalse` given to a `json_concat` or `json_array` `Writer`.
- An `aws_s3` line whose quoted value could close at two places, bar a referer such as `x" "y` before a user agent written as `-` with no quotes.
- CSV `frame` and `read_all` past 1 KiB of column names for each byte of the stream and 1 MiB, with `ParseError::Limit`.
- An INI file whose section headers, counted once per line under each, come to more than 16 times its size and 1 MiB, with `ParseError::Limit`.
- A Java-style pattern of 100,000 `[`, which overflowed a thread's stack.

Python raises in these:

- `StrMatcher.is_match` past the backtrack limit raises `BacktrackLimitError`, as `search` does.
- `json.repeated_key('{"x":tru}')` raises `ValueError`. It gave `None`. `json.unwrap_strings` raises it for a key that isn't valid JSON.
- `parse_many` and `write_frames` given one `str`, and `Signature` given a literal as a list of ints.
- A `PathSet` given `Path.from_pointer("/99999999999999999999")`, a number past an index, raises `ValueError`.
- `time.Zone`, and any `zone=`, given a `timezone` with part of a second in its offset raises `ValueError`.
- `framing.frames` with `encoding="bom"` over a text-mode source raises `TypeError` from its first item.
- `format.CsvReader.feed` past 1 KiB of column names for each byte of the stream and 1 MiB raises `ParseError`, however the stream is split.

To a type checker, `format.parse` and `format.syslog.parse` return `dict[str, _FieldValue] | None`, narrower than `dict[str, object] | None`.

## 0.5.11: values scrub leaves

A name matches in the letters it's written in, and so does an `only_fields` key ([what a name may be](scrub.md#text-names-and-repeat-scrubs)). Each of these was masked in 0.5.10:

<details><summary>Names and values 0.5.11 leaves</summary>

| Left in 0.5.11 | Why |
| --- | --- |
| `%70assword=hunter2`, `pa\x73sword=hunter2` | a name spelled with `%XX` or escapes |
| `api\_key=hunter2`, `password\\=hunter2` | a backslash in or after the name |
| `infoESC[31mcard 4111111111111111` | a colour code draws nothing, so the card word reads as `infocard` |
| `name="sec\tret"; value="hunter2"` | a tab written in a quoted name |
| a Cyrillic, accented or full-width letter in a name | a different letter |
| U+2011 or U+FF3F between a name's words | only `-`, `_` and `.` join |
| U+FE55, U+FE13 or U+FE66 after a name | no longer a separator |
| `{"a":["-v","\u2212password","hunter2"]}`, or a flag opened by U+FF0D, U+FE63 or U+FF0F | none of them opens a flag |
| the `2` and closing curly quote the C runtime splits off a `-Password` in curly quotes, in a list of arguments | each argument is read on its own |
| the second line of a flag's value in curly quotes | the value ends at the line break |
| `{"api": {"key_fingerprint": "<40 hex digits>"}}`, or `key_hash` under `api` | a digest by its own name |
| `password: !a !b !c hunter2xyz` | three or more YAML tags |
| a card split by zero-width or combining characters, or keycaps | not one run |
| a card in superscript digits | not read as digits |
| a card or regional id whose keyword is 30 characters back through combining marks or characters that print nothing, such as U+200B, U+200E and U+FE0F | they count |
| `TerminalSessionId: 2`, `MetadataHttpTokens: required` | no secret |
| `{"HEADERSET": {"Host": "db1"}}` | `headers` is no word of it |
| a secret of few different letters past ASCII under a rule's `entropy`, as `k=` and U+00E9 twice, at 0.4 | entropy is counted by character, not by byte |
| a key on an exception's path, as `bob@example.com` under `except_fields(['users["bob@example.com"].id'])` | masking it would lift the exception from the next scrub |
| an `only_fields` key over 256 bytes | it matches no field |
| a key over 256 bytes, `password` only at its start | its last 256 name it |
| a card number or a rule's secret whose naming key, as `card`, is more than 512 bytes of keys above it | the nearest keys name a value, and everything under a `password` key still masks |
| `value="hunter2"; name="...password"`, the name over 256 bytes | a quoted name is read that far |
| a key straight after a `\t` in JSON a stray quote breaks | `\t` is an escape only inside a JSON string |

</details>

The command rules follow no shell's quoting, and these show text they masked. A `net use` or `net user` row on this page needs an [opt-in rule](scrub.md#opt-in-rules), `windows-net-use-password` or `windows-net-user-password`:

| Left in 0.5.11 | Why |
| --- | --- |
| `net use x: /user:bob; p4ss` | `;`, `&` or `\|` at a word's start or end ends the command |
| `net use \\srv\share /user:"bob p4ss"` | inside the user's quotes |
| `net use /user:bob \\P@ss\w0rd! extra` | `extra` masks in its place |
| `dotnet use \\srv\share p4ss` | `dotnet` starts no command |
| `{"c":"net\u0020use x: \\\\srv\\s p4ss"}` as text | a blank written `\u0020` |
| `net use \\srv\share 2&gt;nul` | `2` numbers a stream |
| `mysql "-u root -h db now` | no flag takes a value from the open quote |
| `cmd: "net user bob\tp4ss"` as text, under the opt-in rule | outside JSON a `\t` before a word may be a name's, as in `CORP\tom` |
| `mysql -h db` and `-pp4ss` on the next line, in JSON held in a record's field | 0.5.10 masked it in records alone. A command ends at its line's end, unless a `^`, a backtick or a `\` after a blank carries it on |
| `\Nnet use x: \\srv\share p4ss` | `\N` is no line break |
| `sh -c "x -h'y --password a' -pp4ss; z` in `mask_text`, which runs no command rules | the first value ends at the `'` closing its string, and `a` masks |
| ``net user bob` `` and the password on the next line | a backtick with no blank before it carries no line on |
| `{"m":"password:\n  a&password = p4ss"}` as text | the value on the next line runs to a blank, so it takes the key glued to it. `a` showed before |
| `ConvertTo-SecureString "a" -AsPlainTextmysql -pp4ss -h db` | the two commands touch, so no `mysql` starts there |

An empty `mysql` password, a share with no password, two variables run together and the bracket after a piped `ConvertTo-SecureString` are left too, as none holds a secret.

### JSON held as text in a field

A record's field that holds JSON as text is read as JSON in 0.5.11, so its line breaks count as they do in plain text. 0.5.10 read the raw characters and its mask ran over them. A list or a next-line value after a stray quote or another credential is left, and so is a here-string. 0.5.10 leaves each of these too when the text stands alone.

| Left in 0.5.11 | Before the value |
| --- | --- |
| `{"m":"load failed: \"password: [\n  \"p4ss\"\n]\""}` | a stray quote right before the name |
| `{"m":"user \"bob password=[\n\"p4ss\"\n]"}` | a stray quote earlier in the line |
| `{"m":"Cookie: a=b\npassword=\n  p4ss"}` | another credential |
| `{"m":"Cookie: a=b\npassword:\n  - p4ss"}` | another credential, before a YAML list |
| `{"m":"ConvertTo-SecureString @'\np4ss\n'@"}` | the start of [a here-string](windows.md#typographic-quotes-and-powershell-text) |
| `{"m":"{\"msg\":\"declined card\",\"ref\":4111111111111111}"}` | a card word in another member, where the number's own key, such as `ref` or `cards`, is no card's |

## 0.5.11: values scrub masks

0.5.10 left each of these, or masked it differently:

<details><summary>Inputs 0.5.11 masks or masks differently</summary>

| Input | Masked in 0.5.11 |
| --- | --- |
| `{"HTTPHeaders": {"Host": "db1"}}`, or under `v2Headers` | `db1`, as under `requestHeaders` |
| a secret of different letters past ASCII under a rule's `entropy`, as `k=` and U+0430 to U+0433, at 1.5 | the secret, its entropy counted by character |
| an empty `X-Api-Key:` above `Authorization: Basic dXNlcjpwYXNz` | `Basic dXNlcjpwYXNz`, not the word `Authorization:` |
| `{"m":"[{\"name\":\"DB_PASSWORD\",\"value\":\"hunter2\"}]"}` | `hunter2` |
| `{"m":"[\"Basic dXNlcjpwYXNz\"]"}` | the scheme and its key |
| `["password", "username"]` | `username` |
| `msg="password: " a="b" c` | all after `password: ` |
| `"pass=word"=hunter2` | `word` and `hunter2` |
| a private key with no END line, each line after `app: ` | every line of it, a last one cut short too where it ends in `=`, or has 12 characters or more and the text ends there, a line end after it included |
| `k=hunter2 ` under a rule of your own with no group, as `k=\w+\s` | `k=hunter2`, the white space after it left |
| `sqlcmd -U sa -z hunter2` | `hunter2` |
| `myCCs 4111111111111111` | the card |
| `<property name="password">hunter2</property>` read as XML (`scrub_xml_with`), or the name in `key`, `field` or `header` | `hunter2`, as under `<password>`. `scrub_text` and `scrub_value` leave that text |
| `<add key="password" value="hunter2"/>` read as XML | `hunter2` |
| `{"@name": "password", "#text": "hunter2"}` | `hunter2` |
| a key, or a `type` or `kind` member, holding a Chinese, Japanese, Korean or Russian card word | the card, as after the word in text |
| `Invalid header value b'abc123def'` | `abc123def`, auth scheme and all |
| `Illegal header value b'abc'123def'` | `abc'123def`, not `abc` |
| `or return character(s) in header value: ' abc123def'` | ` abc123def` |
| `invalid header field value "abc123def" for key X` | `abc123def` |
| `invalid HTTP header value "abc123def" for header "X"` | `abc123def` |
| `{"m":"Bob \u003cbob@example.com\u003e"}` as text, as Go writes `<` | the address alone, where 0.5.10 left `\[EMAIL_REDACTED]`, which isn't JSON |
| `bob\u002Btag@example.com`, `ren\u00e9@example.com` in JSON as text | the address with its `\u002B`, or with its last letter's `\u00e9` |
| `{"m":"\u003c4111 1111 1111 1111\u003e"}` as text, or an IBAN there | the number |
| `<a><password>hunter2</b>` as XML | all of it, as one mask in `<redacted>` |
| JSON that doesn't parse | all of it: each name and value in place, or `{"M":"M"}`, `["M"]` or `"M"`, `M` being the mask |
| two keys `scrub_value` masks alike | every name and value in an object, the names numbered and each mask counted, where 0.5.10 gave one string and counted one |
| `run --password "abc"hunter2 now` | to the line's end |
| `cmd="mysql -h db" -port=5432` | `ort=5432`, as a `-p` straight after the string |
| `password=[x,` ending its line, with no `]` after it | to the end of the text |
| `sh -c 'tool --password 'hunter2' -x'` | to the line's end |
| `'Authorization: Basic 'hunter2''` | to the line's end |
| `password="abc"hunter2` | to the line's end |
| `Bearer "hunter2"`, `Bearer b"hunter2"`, `Bearer Some("hunter2")`, `Bearer token="hunter2"` | from after `Bearer` to the closing quote, where 0.5.10 left the text in the quotes |
| `""password"": ""hunter2""`, as in a CSV cell | `""hunter2""` |
| `ConvertTo-SecureString ("p"+"w") -Force` | to the line's end |
| `ConvertTo-SecureString p4ss -ErrorAction Stop` | `Stop` too, as only `-Key` keeps its value |
| `powershell -c "ConvertTo-SecureString ""p4ss"" -Force"` | to the line's end |
| `$S = "p4ss" \| ConvertTo-SecureString` | `p4ss` |
| `sh -c 'mysql -p''p4ss'' db'` | to the line's end |
| `net use x: \\srv\share 'it''s ok' /user:bob` | to the command's end |
| `net use x: \\srv\share &quot;p4 ss&quot;` as XML text | `&quot;p4 ss&quot;` |
| `net use x: \\srv\share p@ss&amp;dir` | `p@ss&amp;dir`, not `p@ss` |
| an `except_fields` key over 256 bytes | its value, where a rule matches it |

</details>

JSON held in a string is read as JSON two strings down, so what masks in a record masks there. Keep a header with `except_fields(["HTTPHeaders.Host"])`. In held JSON an escape such as `\u00e9` stays as written, but a string a mask goes into is written with the fewest escapes, so `\/` becomes `/`. The word `Bearer`, the blanks after it and a `'` closing its value stay as written. In held JSON two member names that mask alike both become the same token.

Finding where values end has a [reading limit](scrub.md#where-a-text-value-ends), and past it the rest of the text masks. A JSON array on one line reaches it when about 35 or more of its records each hold `password: | # note`, or a `password: ` whose curly quote never closes. Scrub each record on its own to keep the others.

## 0.5.11: patterns and grok

Where 0.5.10 did otherwise, 0.5.11 gives:

| Pattern and input | 0.5.11 gives |
| --- | --- |
| `[ab--A]` on `a`, `ascii_case_insensitive(true)` | no match |
| `(a)*b?(a)+(?=c)` on `aac` | group 1 is the first `a` |
| `(?<=a)b` with backtracking on the bytes `FF 20 61 62` | a match |
| `(?>x*)` with backtracking on a two-byte letter and `a` | 3 matches, was 2 |
| `(;).+?\1` with backtracking on `;ab`, the byte `FF` and `cdef;` | no match, as `.` takes no bad byte |
| `(a)\Kb` with backtracking on `abab`, replaced by `[$1]` | `a[a]a[a]`, was `aba[a]` |
| `(\Gk)\|(k)=\w+` with backtracking on ` k=x`, replaced by `[$2]` | ` [k]`, was ` []=x` |
| `a\|b(?<=\Kab)` with backtracking on `ab`, in `split` or `replace` | `[a][b]` from `replace` with `[$0]`, was a panic |
| `(?i:a)+b??a*(?!z)`, `ascii_case_insensitive(true)`, on `ab` | `a`, was `ab` |
| `a$\|b\z`, Java dialect, `find_within` to 1 of `a\n` | `a` |
| `[a-z]+$`, Python dialect, `find_within` to 3 of `abc\n` | `abc` |
| `ab$\|a\|x\z`, Java dialect, `find_within` to 2 of `ab\n` | `ab`, was `a` |
| `captures_at` from past the end | no match |
| `(?i)[\Qab\E]` under `Dialect::Pcre` | folds case |
| `[\E^a]` or `[\Q\E^a]` under `Dialect::Pcre`, on `b` | a match, as the `^` negates. Write `[\^a]` for the two characters |
| `a(?#\)b(?#)c` under `Dialect::Python`, on `ac` | a match, where it matched `abc` |
| `\d` under `Dialect::Python` with `ascii_classes(true)`, on `\u{663}` | no match, as the option now reaches `\d`, `\w` and `\s` |
| `[a\E-z]` under `Dialect::Pcre` | a range |
| `(X[ab&&aB])` as a `regex_flag: i` rule, on `Xb` | a match |
| `a\/*` on `a/.git`, `literal_separator(true)` and `literal_leading_dot(true)` | no match |
| `{a/**,c}` on `a/b/c`, the glob crate's options | a match |
| `%{WORD:["a.b"]}` | the field `["a.b"]`, quoted once |
| `id=%{INT:a=\d{3}}` and `code %{INT:b}` as two patterns, on `code 12345` | `b` is `12345`, was `123`, as an inline definition holds in its own pattern |
| `v=(?<v>\d{4}?)` on `v=12`, `Dialect::Oniguruma` | a match with `v` empty, as `{4}?` is an optional `{4}` |
| `(?<é>x)` on `x` | the field `é`, which was left out |

- `find_within` on a span inside one character finds no empty match for `(?:x|)`, outside `Dialect::Rust`.
- `replacen_str` given a replacement that isn't UTF-8 no longer writes it inside a character.
- With `const b: u8 = b'x'` in scope, `grok!("^[a-z]+$")` missed `abc`. With a constant `m` or `e` in scope, `pattern!` and `glob!` failed to compile.
- A compiled `grok!` counts open loop passes across all its loops, so `^(?:ab)+ab(?:cd)+cd$` on 100 of each runs on the regex, fields the same.
- Under `Dialect::Python`, `(?x)a#c\` with a line end and then `b` matches `a`. It matched `ab`.
- `validate(true)` and `wide_ipv6_zone(true)` keep an `IP`, `IPV6` or `IPORHOST` you defined. 0.5.10 put the stock one back over a `Library::add`. An empty library gains none of the three.
- A [chain](strmatch.md#chains) such as `([a-z]+)=([0-9]+)` or `"(.*?)"` gives `byte:chain` from `reason()`. For `[0-9]+`, `tier()` gives `Tier::Byte` and `cost()` gives `None`.
- `grippo_strmatch_regex_fallback_total` counts matchers on the `Regex` and `Backtracking` tiers alone, so check any alert on it.
- Grok under `Dialect::Pcre` reads `[[:]x:]]` as PCRE2 does and no longer matches `x]`.
- Building a `StrMatcherSet` of two or more regexes takes 1.4 to 2.2 times the instructions it did, and each line read after it takes fewer. So build a set once and keep it.
- Field estimates were counted again, so check any `over_estimate` threshold. `PORT` rises. `INT`, `NUMBER`, `POSINT`, `NONNEGINT`, `IPV4`, `IPV6`, `IP`, `HOSTNAME`, `IPORHOST`, `HTTPDATE`, `BASE10NUM` and `URIPATH` fall.

| Stock pattern | What differs |
| --- | --- |
| `S3_ACCESS_LOG` | `source_region`, `rest` and a client of `-` |
| `BRO_CONN` | `local_resp` and `ip_proto`, and `-` for `missed_bytes` misses |
| `SYSLOG5424LINE` | a line with no message, spaces kept |
| `GLOG`, `KLOG` | a file name with a blank, `GLOG` no year |
| `INGRESS_NGINX` | ` : ` between upstream groups |
| `VPC_FLOW_V2` | version 2 and no other |

## 0.5.11: parsers, XML and JSON

How 0.5.11 reads each input, where 0.5.10 read it another way:

| Input | Read in 0.5.11 |
| --- | --- |
| CEF `msg=x  act=y` | `msg` keeps its space |
| LEEF 2.0 with `\` as its separator | split on `\` |
| `kv` `user="ACME\bob"`, default reading, Rust and Python | `user` is `ACME\bob`, was `ACMEbob`. `\\` and an escaped quote are undone as before, and any other escape, such as `\n`, stays as written |
| HEC `{"fields":{"event":"x"},"event":true}` | `event` is `true` |
| syslog `<14>.NET started` | the message keeps its dot |
| syslog `<13>1 - h a 7 - -42` | the message is `-42` |
| syslog `<13>1 2026-01-01T00:00:00Z web01 sshd started with -D flag` | no `procid` or `msgid`, and `started with -D flag` is the message |
| syslog with JSON straight after the timestamp | the JSON is the message |
| syslog `<13>1 - h a - - - `, a byte order mark, `  {"x":1}` | no leading spaces, and the format is `ndjson` |
| syslog `<134>Jan 15 09:00:01 devname="HQ-01" action=deny` | no hostname, and all of it is the message |
| syslog structured data whose ids, counted once a param, pass 16 times the line and 1 MiB | the header alone, and the message starts at the `[` |
| Prometheus `#HELP x y`, `#TYPE x gauge` or `#UNIT x y` | a directive, not a comment |
| Prometheus `#HELP` or `#TYPE definitions below` | `Malformed` |
| MessagePack `[0xc1]` | `Malformed` at 0, not `NoMatch` |
| a MessagePack key that isn't UTF-8 | the offset is the bad byte's, not 0 |
| HEC `"event":{"a":1},"fields":{"x":"1","x":"2"}` | `x` twice |
| an HTTP reason phrase that isn't UTF-8, as Latin-1 text is | `reason` holds its bytes, not nothing |
| `.properties` or `dotenv` with a key twice | the last value |
| `dotenv` `KEY= # note` | an empty value |
| `<r x="1"><_x>2</_x></r>`, `attr_prefix: _`, `meta_key: null` | `{"_x":"1","__x":["2"]}` |
| `p:x` and `q:x` attributes in one namespace, `expand` | one key with both values |
| `json_concat` of `truefalse` | two records |
| a `json_array` stream of `[truefalse]` | `true`, an error and `false` |
| `json_file`, a line with a trailing comma or text after it | as it came, joined to nothing |
| `json_seq`, an RS after a backslash in a string | the text ends there and the next one is read |
| UTF-16 that starts with two byte order marks | the second is text |
| `repeated_key` on `42` or `true` | `None` |
| `auto`, with your own `hec` or `beats` registered over the stock one | not tried until `candidates` lists it |
| XML `<r><a><![CDATA[&#32;]]></a></r>` at the path `r.a` | text, not `Empty` |
| XML `&#`, 40 zeros and `65;` at a path | `A`, not `Malformed` |
| `<?xml-stylesheet encoding="windows-1252"?>` before UTF-8 XML | UTF-8, not windows-1252 |
| a `carry` of `/r/@xmlns` | nothing, not the namespace |

Formats:

- A quoted value in an Apache or nginx format ends at an unescaped quote.
- MessagePack and protobuf bytes in a list that aren't UTF-8 are base64. OTLP infinities are `Infinity` and `-Infinity`.
- `base64` padding out of place points at the first `=` and names the fault there. `AA==A` was offset 4, `a symbol after the padding`, and is offset 2, `padding before the end`.
- W3C logs under a `#Software:` line naming IIS or the Windows HTTP Server API keep a quote in a value. 0.5.10 dropped the pair round it, and rejected a record where two values together looked like one quoted one.
- `headers` takes `Content-Length: unknown`, and `M-SEARCH` is read as a method.
- `uri::java::parts` reads an input as JDK 25 does, [within limits](uri.md#the-java-reading), [as below](#java-uri-parts). A host zone holding a `-`, as in `[fe80::1%25eth-0]`, gives the `Url` reading under a scheme Java has a handler for, such as `http`, and `None` under any other.
- `html::strip_html` ends a `script` or `style` element at its end tag's first `>` outside a quoted value: `<script>x</script a=">">after` gives `"\nafter"`, where it gave `"\n\">after"`, and `<script>x</script a=">visible"` gives `""`, where it gave `"\nvisible\""`.
- Between words, `windows::powershell` skips a backtick before a blank, a line break or the end of the text, as PowerShell's own tokenizer does. One that ends the last word stays.

### Java URI parts

| Input to `uri::java::parts` | 0.5.10 | 0.5.11 |
| --- | --- | --- |
| `mongodb://app:s3cret@db-a:27017,db-b:27018/x`, `http://u:p@my_host/a`, `http://bob:x@db_host:5432` | `user_info` given | no `user_info`, so no `username()` or `password()` |
| `http://a@b@h:80/a` | a host and `user_info` | neither |
| `mailto:u[1]@example.com` | `Url` with a path | `Opaque`, no path |
| `urn:[x]` | `None` | `Opaque` |
| `http://[::1%eth0]/%41` | `Url`, decoded path `/%41` | `Uri`, decoded path `/A` |
| `http://h:+80/a b`, `http://h:-1/a b`, `http://h:-0/a b` | `None` | `Url`, port 80, none and 0 |
| `http://h:80:90/a b`, `http://h::80/a b`, `http://h:80:/a b`, `http://::1/a b` | `Url` | `None` |
| `foo:`, `foo:#f`, `//`, `foo://` | `Uri` | `None` |
| `http:`, `https://`, `https:#f` | `Uri` | `Url` |

XML, JSON and records:

- CDATA line ends read as `\n`, and a `carry` of `@id` reads the `id` attribute, not `xmlns:id`.
- An `XmlError::Malformed` offset counts a byte order mark, and a DOCTYPE is `XmlError::Doctype` as soon as `<!DOCTYPE` is read.
- A form feed isn't white space: the `xml` parser names a keyed element by one, and `record::Xml` walks one beside a child element as `#text`, and one that is a whole comment, a keyed name or part of an instruction's target as itself. A keyed rule's `@id` or `a[1]` is found by that name when no attribute or child matches, and an `XmlAt` found without the rules finds no keyed name.
- `splice_text` writes a character past ASCII as a number reference in a US-ASCII, ISO-8859-1 or windows-1252 document.
- `otlp_protobuf` gives each log record's bytes as the sender wrote them, where it wrote them again in field number order. The fields read from them are the same. Its `resource` and `scope` bytes are the sender's too, with its field order, a field written twice and an explicit zero, so code that compares, hashes or merges them sees a difference. Decoding and encoding them gives the old bytes.
- A `json::Paths` path over 128 containers deep no longer fails the other paths.
- `ParseOutcome::error()` gives the fallback parser's error where no earlier one had one, and a named or `fallback` parser that takes nothing gives its call back to `max_invocations`.
- `Fields::write_to` into an empty `Fields` leaves out a repeated element with no field.
- `framing::frames` gives every `WouldBlock` and `TimedOut` as an item and never ends on one. 0.5.10 ended the stream at the second in a row. Wait for the reader or stop when one comes, as a loop that skips errors, such as `.filter_map(Result::ok)`, now spins on a quiet socket.

Pass `Fields::rollback` what `mark()` gave. A `SinkMark` built from `len()` drops extra fields from a record with repeated elements.

## 0.5.11: filters

- On a layered record with a bad value, `ProgramSet::matching_record` finds every filter `outcomes_record` reports true, and `first_record` the first. They left some out.
- On the cel fallback, over 1,296 `has()` tests and backtick-quoted root names compile. They were rejected as `Limit`.
- A `ProgramSet` filter of over 64 field paths no longer fails the set with `SetError`. It's listed in `refused()`, or runs on cel under `Fallback::Cel`, so check `refused()`.
- `timestamp(0).getHours` with an unknown zone ending in `overflow` is `EvalError::Function`. It was `Overflow`.
- With `dotted_root_keys`, `a.b == 1` on `{"a":{"b":1},"a.b":}` is `Error(Malformed)`. It was `True`.
- A record that starts with two byte order marks is `Error(Malformed)` under `whole_record`, and so is a `record::Json` that starts with one. Both were `MissingRoot`.
- `parse` gives `!!a == b` a root span over the whole text. It started at `a`.
- `check` marks `matches` in `matches(a, "x")` when regexes are off. It marked the whole text.

## 0.5.11: layers and dates

Layers:

- Where two `Hint::Json` fields sit above a path, `Fields` reads the nearest. With `a` as `{"b":{"c":1}}` and `a.b` as `{"c":2}`, `a.b.c` is 2, where it was 1.
- `find_below` from a parent `walk` gave reads on into the layer. It gave `WrongParentType`.
- A key below a JSON list read as a layer, or below a layer whose text opens with a form feed, is `WrongParentType`. It was `MissingField`.
- A JSON pointer's number past an index, `/a/99999999999999999999`, is `MissingField` on a list. It was `WrongParentType`.
- `LayerError::class` is `ErrorClass::Limit` for too many hops or a field with too many keys. It was `Refused`.
- `Layered::splice` writes a raw JSON layer's edit back as JSON, and a replacement for a repeated field reaches every spelling of its name.
- `write_json` keeps the `x` keys of `a..x` and `a.["x"]` apart. It merged them into one list.

Dates:

- `N` in a Java-style pattern reads nanoseconds since midnight. `yyyy-MM-dd N` reads `2026-12-09 3600000000005` as 01:00:00.000000005. Write `S` for a fraction of a second. Every other clock letter has to agree with `N`, in either order.
- `yyyy z-'x'` reads `2026 UTC-x`, which it rejected.
- `ts=%s.%f` reads `ts=-0.5` as half a second before 1970. It read half a second after.
- With a record date of 2020-01-01, `%G-W%V-%u %H:%M` reads `2026-W50-3 01:00` in the week the text names, not on the record's date.
- `%j %H:%M` reads `100 01:02` in the year of `TimeDefaults`, else the one `year_rule` takes from its `now`, and is `NoYear` with neither. It failed as `Syntax`.
- `JulianDay`, `ModifiedJulianDay`, `OleDate` and `Excel1904` read a fraction past 18 digits, which can add a nanosecond.
- `RenderFormat::Rfc3339` writes an offset of 24 hours or more in UTC, and `RangeError::Hour` no longer prints `0..=23`.

## 0.5.11: Python

- `is_match` and `StrMatcherSet` on a `str` match whole characters, so `(?-u:\xC3)` finds nothing inside a two-byte letter.
- An `int` or `float` subclass is read by its value, whatever it prints: `scrub_fields` gives 1.5 for `numpy.float64(1.5)`, where it gave the text `np.float64(1.5)`.
- `scrub_value` writes a key that is a number by its value: with `class Code(int, Enum): OK = 7`, `{Code.OK: 1}` gives `{"7": 1}`, where it gave `{"Code.OK": 1}`. A value still masks where what the key prints names a credential. A dict holding that key and `"7"` both comes back as `"<duplicate keys>"`.
- `scrub_value` counts each `(name, value)` pair in a list against `max_nodes`, so with `max_strings=None` a list of 40,000 credential pairs is elided, where every pair was read.
- `scrub_fields` masks the name of a `None` field where the name holds a secret.
- `TimeReader.read(zone=Zone(...))` reads the zone that `Zone` holds, so an `aliases` entry for its name no longer applies.
- `framing.frames` raises `BlockingIOError` for a `read()` that gives `None`, and the next call reads again. It raised `TypeError`, and a second one ended a stream with an `encoding`.
- A parsed field that is a list or a dict keeps the first of two equal keys, as a filter reads it: `[{"z":1,"z":3}]` gives `[{"z": 1}]`, where it gave 3.
- A CEL filter on a dict reads the fields it names and no other, so a huge int or deep list elsewhere doesn't raise ([records and errors](python-cel.md#records-and-errors)).
- A grok `:int` value is a sign and ASCII digits, so `1_2` and ` 12 ` stay text.
- An epoch `int` past 64 bits keeps its last digits. `to_float` gives the nearest `float`, or `out_of_range` where that's infinite, and `to_bool` and `to_ip` fail with `not_boolean` and `not_ip`. An int past Python's digit limit still fails with `out_of_range`.
- A `datetime` offset with part of a second is read whole, and `TimeReader.read` takes a `Zone` with a POSIX rule.
- `IpSet` and `IpNetwork` read an `ipaddress` object by its bytes, so a scope id works and an `ip_interface` is read as its address. `IpSet(["10.1.2.0/24"])` contains `ip_interface("10.1.2.3/8")`, which raised `ValueError`.
- `LiteralRowSet.matching_values` compares `nan` and the infinities as `matching` does.
- `strip_html` and `percent.decode` give U+FFFD for a lone surrogate in text they leave otherwise unchanged.
- An `XmlError` from `XmlPathSet.read` for a malformed document has `offset` `None` and names no byte, where `offset` was 0.

## 0.5.11: fixes that need no change

- An object that keeps the `Formats` or `ParsePlan` its own method is registered in is freed once nothing else holds it.
- Two threads on one `Scanner` or `CsvReader` no longer hang the process.
- `CsvReader.feed(..., last=True)` ends the stream whatever it raises, and the column name limit has the `limit` kind.
- `format.parser("hec").parse` reads an event with a quote or a line end. It raised `ValueError`.
- `Dialect::Pcre` reads `x{,}` and `x{ x}` as text, and `Dialect::Python` reads a named group in a lookbehind.
- A literal set with a word boundary returns matches as it finds them, so 256 nested literals take 7 MB, where they took 400 MB.
- `ZoneNames(windows=True)` takes an alias for a Windows zone name. `aliases`, an `allow` list and XML `prefixes` take any `Mapping`.

## Added in 0.5.11

- The `regex` feature, off by default, adds `grippo::regex`: the regex crate's API with the same answers. Change `use regex::Regex` to `use grippo::regex::Regex`, except where another crate takes the type ([moving from the regex crate](regex.md)).
- Python's `from grippo import re` stands in for [`re`](python.md#in-place-of-re).
- Your own grok fields ([how](grok-reference.md#your-own-fields)), CEL functions ([how](cel-fallback.md#your-own-functions)) and personal data checks ([how](scrub.md#your-own-checks)). With the `check` feature, `check::field` and, with `expr-cel` too, `check::function` test the first two, and `custom_parts()` on a `Grok` or `Program` names the ones it holds.
- The `semver` feature, off by default and on in the Python wheel, adds [`%{SEMVER}`](grok-reference.md#versions) to `grok` and [Kubernetes' CEL functions](cel-fallback.md#versions) for versions to `expr-cel`, such as `semver(agent.version).isLessThan(semver("8.15.0"))`.
- `Dialect::JavaScript` reads more patterns with a lookahead capture in a repeat, such as `(?:(?=(a))a)+`.
- `grippo::text` adds `collapse_whitespace`, `expand_vars`, `name_words` and the snake, kebab, camel and Pascal case calls. Python has them as `grippo.text`.
- `convert::parse_bool_words` reads `yes`, `no`, `on`, `off`, `1` and `0` as well as `true` and `false`.
- `grippo::score::all()` and `Field::score` give a primitive's [score out of 10](adding-a-primitive.md).
- `ProgramSet::reads()` lists the fields a set reads, and `record::PlainLiteral` is public.

## To 0.5.10

0.5.10 (sandline release) is the release DFE 2.2.6 pins, and the baseline later releases are measured against. It changes no API.

- A JavaScript-dialect pattern with a repeat JavaScript runs differently from the other engines is now rejected by name: an optional group that tries empty first, or a capture that some iteration may not set, such as the sign in `(,(\+|-)?\d+%){2}`. Before, it built and could match other spans or captures than JavaScript. Make the group need a character, or move the capture outside the repeat.
- A CEF or LEEF header that doesn't end in the first 16 KiB of its line is no match. 0.5.9 read one of any length.

## To 0.5.7

- `KvReading::Elasticsearch` (`reading: elasticsearch`) splits a line as the Elasticsearch `kv` processor does, with literal `pair` and `separator` and no quotes. `KvConfigError::ElasticsearchReading` refuses the settings it can't take. `KvReading` is `#[non_exhaustive]`, so a `match` on it already has a `_` arm. `KvConfig::strip_brackets` is the processor's `strip_brackets` and reads under that reading only. `pair_pattern` and `separator_pattern` take the processor's Java regexes there, with lookbehind at the start and lookahead at the end, and `KvConfigError::ElasticsearchPattern` refuses one that can't run exactly. Python takes the same settings in `kv_pairs` and `format.parse`.

## To 0.5.5

- `GrokBuilder::lossy_utf8(true)` reads each invalid UTF-8 sequence of a line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA` match it. The default reads a line with an invalid byte as bytes, as before.

## To 0.5.3

- `GrokBuilder::atomic_number(true)` builds a pattern that ends the number in `.*` on a whole line, or follows it with `%{SPACE}%{WORD}` or another rest that can't start on the digits and point a shorter number leaves. Each failed with `GrokBuildError::Atomic` before.
- `GrokBuilder::ascii_classes(false)` reads `\d`, `\w` and `\s` under `Dialect::Oniguruma` as Oniguruma's default syntax does, in VRL and the `grok` crate. The default stays ASCII, as joni and Onigmo read them.

## To 0.5.2

- `IpSet::with_families(entries, Families::Apart)` builds a set that keeps IPv4 and IPv6 apart: `::/0` holds no IPv4 address, an IPv4 address is held by IPv4 entries only, and an IPv6 address, an IPv4-mapped one included, by IPv6 entries only. `IpSet::new` reads as before, with `Families::Mapped` ([field.md](field.md#sets-of-networks)).

## To 0.5.1

- Python: `Program.eval`, `Program.matches`, `ValueProgram.eval` and `ProgramSet.matching` take a parsed `Mapping` as well as `bytes` and `str`. A record of any other type is still a `TypeError`, its message now naming `Mapping` too. `Refusal` has a `diags` list, which `grippo.expr.check` fills and every other refusal leaves empty ([python-cel.md](python-cel.md#syntax-trees)).

## To 0.5

0.5.0 (gunrain grind) ground the hot paths down on Gungraun's instruction counts. These API changes came with it.

### Errors and results

- `RefusalError`'s `span`, `why` and `class` are methods: `span()` returns a `Range<usize>`, `why()` a `&str` and `class()` an `ErrorClass`.
- `ParseOutcome`'s `layers`, `rest`, `status` and `error` are methods: `layers()` returns a `usize`, `rest()` an `Option<Range<usize>>`, `status()` a `ParseStatus` and `error()` an `Option<&ParseError>`. `instance(&plan)` is `None` for a plan that didn't parse the record, where it gave the name at the same index in another plan.
- `TimeFormat::strptime`, `RenderFormat::strftime` and `FormatCache` return a `FormatError`. It holds the `Directive` and `Pattern` variants that `TimeError` had.
- `TimeError` is `Copy`. `Range` holds a `RangeError` and `Syntax` a `&'static str`, so a rejected time read no longer has jiff's message text or `source()`.
- `ZoneError` is `Copy`.
- An error's byte position is `offset`, and its words are `reason`: `at` is `offset` in `json::KeyError::Malformed`, `PathError::Syntax`, `xml::XmlPathError::Syntax`, `strmatch::BuildError::GlobSyntax`, every `ReplaceError` variant, `uri::percent::PercentError::BadEscape` and `framing::PointerError::Tilde`, and `why` is `reason` in the two `Syntax` variants.
- `json::Slot` reads as `xml::Slot` and `record::Miss` do: `MissingKey` and `MissingParent(i)` are `MissingRoot`, for the path's first key, and `MissingField(i)`, for the key or index at step `i` after it. `xml::Slot` is `#[non_exhaustive]`, so a `match` on it needs a `_` arm.
- Every public error type implements `Classify`: `IpNetworkError`, `IpSetError`, `RangeError`, `ZoneError`, `AccessError`, `FieldsJsonError` and `UnknownLogFp` gain it.

### Renames

- `Scrubber::gitleaks()` and `ScrubRules::gitleaks()` are now `bundled()`, which adds grippo's own rules to gitleaks' defaults. Python's default config is the bundled rules too. `GITLEAKS` still holds gitleaks' rules alone, so code building from it doesn't get grippo's. Build from `BUNDLED` or `RuleConfig::bundled()` instead.
- `Parsed::Body { span, hint }` is `Parsed::Body { span, format }`, and `Decoded::with_hint` and `hint()` are `with_format` and `format()`. A process that registers more than 64 distinct formats gets `other` from `ParseOutcome::format()` for each past the 64th.
- A parser builds from its config with `from_config`: `Csv::new(config)`, `CsvReader::new(config)`, `Kv::new(&config)` and `Dissect::new(&config)` are `from_config(&config)`. `Csv` and `CsvReader` take the config by reference, as the others do.
- `expr::Options`' setters are `with_allow_regex`, `with_root_presence`, `with_missing_parent_false`, `with_dotted_root_keys`, `with_fallback` and `with_whole_record`. The fields keep their names.
- `SetMatch::pattern_idx` is `index`, as `SignatureMatch` and `SetError` name theirs.
- `json::LiteralIndex` and `record::LiteralRows` are both `LiteralRowSet`, as the other matcher sets end in `Set`. On `record::LiteralRowSet`, `first` and `matching` are `first_record` and `matching_record`, as `ProgramSet` names them, and `index()` is `json()`.
- `framing::WriteRefused` is `WriteError`, `strmatch::BacktrackLimit` is `BacktrackLimitError`, `expr::Refusal` is `RefusalError` and `parse::both_paths::Disagreement` is `DisagreementError`. Python's `grippo.Refusal` keeps its name.
- Cargo features: `formats` is `formats-native`, `stock` is `formats-common`, `both-paths` is `parse-both-paths`, `compare-number` is `json-compare-number` and `meter` is `grok-meter`. `full` keeps its name and now turns on `format-kv-patterns` too.

### Types and construction

- `NumberText` no longer implements `fmt::Write`. Take a number's text from `write(number)`.
- These types are `#[non_exhaustive]`, so a later field or variant ships in a patch: the structs `Arg`, `Capture`, `ChainError`, `Family`, `field::Field`, `FieldValue`, `LayeredBytes`, `SetError`, `TimeDefaults` and `ua::{Client, Device, DeviceRule, Os, OsRule, Rules, UserAgent, UserAgentRule}`, and the enums `Edge`, `Escaped`, `Levels`, `parse::Scope`, `field::Scan`, `ua::RegexFlag` and `Specificity`. A `match` on one of the enums needs a `_` arm, and destructuring one of the structs needs `..`. Code `grok!` writes reads a `Scan` a later grippo adds as `Defer`, so the regex decides.
- Build `Capture`, `FieldValue`, `LayeredBytes` and the three ua rules with `new`, `TimeDefaults` with `default()` and its `with_zone`, `with_year`, `with_now` and `with_year_rule`, and `Rules` from `default()` with its lists pushed to.
- `Chain`'s field is private. Make one with `Chain::from(hops)` or by parsing text, read it as a slice (`chain.iter()`, `chain[0]`) and take the hops back with `Vec::from(chain)` or `for hop in chain`. A hop can be edited in place, as `for hop in &mut chain` does, and none can be added.
- `scrub::LogFp::ALL` is a `&'static [LogFp]`. `log_fp` and `skip_log_fp` take any iterator of `LogFp` or `&LogFp`, so `log_fp(LogFp::ALL)` still reads.
- `grippo::parse` exports `EditSink`, `FieldEdits` and `Scope`.
- `Parser::parse_counted` is `#[doc(hidden)]`, outside the API a release keeps stable. A custom parser implements `parse` and keeps the default.
- `record::KeyPath`, which `Walk::walk_named` passes with each name, is `#[doc(hidden)]` too. It takes a `KeyVisit`, `&mut dyn FnMut(&str) -> ControlFlow<()>`, and returns a `ControlFlow<()>`, where the 0.5 prereleases' took `&mut dyn FnMut(&str)` and returned nothing. A `walk_named` that builds one writes `|visit: KeyVisit<'_>| keys.try_for_each(|key| visit(key))`, and the visit returns `Break` once it needs no more keys.

### Values and frames

- `Fields::write_json(reading, &mut out)` writes a record as one JSON object that `serde_json` reads, or returns a `FieldsJsonError`. Use it in place of a writer of your own ([record.md](record.md#sources)).
- `Fields::write_json` writes a repeated XML element as a list of objects. Code that handled `FieldsJsonError::Clash` for one can drop that path.
- `TimeReader` and `BatchReader` have `read_number(n, &record)`, which reads a `number::Number` as `read_value` reads it, so code that builds a `Value::Int`, `Value::UInt` or `Value::Float` only to call `read_value` can pass the number. It replaces the `read_int`, `read_uint` and `read_float` each had in the 0.5 prereleases. The `time` feature exports `grippo::number`.
- A repeated JSON key reads as its first copy on every read route. `json::repeated_key(bytes)` gives the first repeated key at any depth as a `RepeatedKey { name, offset }`. A pipeline that filters then stores rejects a record unless it gives `Ok(None)`, because an `Err` stops the walk before a later repeat ([record.md](record.md#raw-json)).
- `FramingPlan::frame_each(input, state, now, each)` gives each record to a closure in place of a `Vec`. `frame` is unchanged. A `FrameState` that `finish` ended no longer keeps its stream buffers, so the next stream's first cut record allocates again.
- `Frame::context` is a `FrameContext` in place of a `Vec`. It derefs to the same slice of `(name, bytes)` pairs, and an empty one costs nothing to make or drop. Build one with `collect()`.
- `StrMatcher::reason()` on the byte and literal [tiers](strmatch.md#tiers) starts with the tier, `byte:` or `literal:`, in place of `shape:`. `shape:contains-byte` is `byte:contains`, `shape:byte-set` is `byte:set`, `shape:contains-literal` is `literal:contains`, `shape:exact-match` is `literal:exact`, and `starts-with`, `ends-with` and `exact` take `byte:` for one byte. Update any code or dashboard that matches on the old strings.
- `StrMatcher::cost()` gives the row of the engine the plan runs: `literal`, a compare at a fixed place, for an anchored literal or start classes, where it gave `memchr` or `memmem`. A class run that ends the haystack has no row and gives `None`.

### Text readers

- A dissect pattern with a `\r` or `\n` that misses on the trimmed input is retried on the input as given, so `...\r\n\r\n` matches an HTTP request that ends in its blank line. A line that matches today reads the same. `DissectConfig::trim_line_end` set false skips the trim, so the last key keeps a line end.
- `strip_html` decodes character references in text with no tag too, as Lucene's `HTMLStripCharFilter` does: `a &lt; b` gives `a < b`, where 0.4 returned it as written.
- `logfmt` undoes the escapes Go's `strconv.Quote` writes, so `msg="a\tb"` gives a tab where 0.4 kept `\t`. `KvConfig::escapes` picks the set, `basic` for 0.4's reading and `go` for logfmt's.
- `KvConfig::escapes` other than `basic` under the pairs reading fails `Kv::from_config` with `KvConfigError::EscapesReading`, because the pairs reading undoes only `\\` and an escaped quote, whatever the set.
- `KvConfig::whitespace` `strict` under the pairs reading fails `Kv::from_config` with `KvConfigError::WhitespaceReading`, because the pairs reading splits on the separator with the text around it.
- A `grok!` pattern the regex can't build fails your crate's build, where it failed on the first line.
- Under `literal_leading_dot`, a glob that nests `*{...}` more than 4 deep fails to build before 0.5.11, where 0.4 built it with the leading-dot rule broken. From 0.5.11 it builds up to 128 deep, less where the regex grows too large.

### Limits, scrub and Python

- The `au-abn`, `au-acn`, `au-medicare` and `au-tfn` checks are back, off by default: `ScrubRules::builder().regions(["au"])`, or `regions=["au"]` in Python ([scrub.md](scrub.md)).
- `max_invocations` over 65,536 fails `ParsePlan::compile` with `PlanError::OverLimit`, as `max_depth` over 64 does.
- `XmlConfig::check` and serde refuse an empty `attr_prefix` (`EnvelopeError::EmptyAttrPrefix`) and an element `carry` entry at or inside an earlier entry's element (`EnvelopeError::CarryOverlap`), which wrote one key twice or dropped the entry.
- Python: the wheel is abi3 for Python 3.11 and later, where it needed 3.14. <!-- doclint-disable-line DOC-AGE-2 -->
- Python: `known_rules()` returns `RuleId(rule, layer)` rows. They compare equal to the `(rule, layer)` tuples it returned and unpack the same.
- Python: `MISSING`, `NULL` and `COMPOSITE` come back from `pickle` and `copy` as themselves, so `is MISSING` holds on a copied result.

## Behaviour in 0.5

0.5 also changes what some inputs read as and what some rules mask. Check each item against your code.

**Parse and formats:**

- Three stock grok patterns are wider, as the upstream grok library's legacy patterns have them. `SYSLOG5424PRI` takes any number where it stopped at 191, `PROG` runs through a colon where it stopped before one, and `MONGO3_SEVERITY` is one word character where it took five letters. Lines they dropped or split wrongly now match.
- `chain: auto` with the default `fallback: raw` detects the body of the last parser. A CEF or JSON message inside syslog is parsed where it stayed a plain `message` field. It needs `detect_bodies` on and room under `max_depth`, and `auto*` and `detect_bodies: false` read as before.
- `Formats::register` and `register_factory` return `ResolveError::Undetectable` when `auto` detects the parser being replaced and can't detect the new one. A plan rejects a `candidates` name `auto` can't detect ([parse.md](parse-reference.md#formats)).
- A JSON reader rejects a raw byte under 0x20 inside a string, and a string with no closing quote. It took the last byte of an unclosed string for the quote.
- A raw snappy block whose header length is over 22 times its size is rejected before a buffer is allocated.
- YAML alias expansion stops where the nodes the aliases expand to pass 100 times the events read. The 64 MiB document cap alone let a 459-byte record grow to 27 MB.
- MessagePack nests 64 containers, the root counted, then returns `ParseError::Limit`. It stopped near 31, because rmpv counts each container twice.

**Format readers:**

- Protobuf nested past the 100 levels prost decodes is `ParseError::Limit`, as past 64 already was, where it was `Malformed`.
- A Prometheus sample timestamp of `NaN` or an infinity is `ParseError::Malformed`.
- A dotenv value with no quotes ends at the first `#` after a space or a tab, so `KEY=foo\t# note` gives `foo`.
- A `.properties` `\u` escape needs four hex digits. `\u00zz` fails the record.
- `apache_pattern` refuses `%%{`, and a `%{...}i` header name holding `+`, `?`, `*`, `&` or `/`, with `AccessError::Directive`. Dissect can't write either.
- `Syslog::cisco(true).fp_estimate()` is `None`, because the false-positive count is for the stock reading.

**Time:**

- A `TimeReader` whose `ZoneNames` has an alias reads an RFC 2822 zone word through the alias first, `EST`, `GMT` and `UT` included.
- Java `yyyy` and `uuuu` need four year digits, so `23-01-01 00:00:00.0023`, `-23` and `-023` are rejected under `yyyy-MM-dd HH:mm:ss.SSSS`.
- A Java `H` or `k` hour on the other side of noon from its `a` is `RangeError::Impossible`, as `14:30 AM` is.
- An unknown Java region id is `TimeError::Zone` in a stamp with no year too, and outranks a bad date.
- .NET ticks and TAI64N out of range are `RangeError::Instant`.

**Framing:**

- Octet-counted framing reads the count once and stops at the first digit past the frame cap, so a long digit run costs time in proportion to its length.
- A stream framing's `FrameError::Malformed` offset counts from the stream's start, where 0.4 counted from the start of the input that call was given.
- A JSON pointer framing that misses still reads the rest of the document, so `{"a": 1 garbage}` at `/a/b` is `FrameError::Malformed` where 0.4 framed nothing.

**Scrub, expressions and records:**

- The bundled scrub rules mask more. They catch a private key whose END line a size cap cut off, GitHub App installation tokens, Slack rotated access and refresh tokens, and the password after mysql's `-p` and sqlcmd's `-P`.
- `expr::check` and `compile_with` reject `0X1F` (CEL hex is a lowercase `0x` only) and `1e999` (a double that overflows). The lowering accepted both.
- Both CEL parsers reject text over 100,000 code points.
- `Record::value_exact` keeps the text of a number inside a list or a map. A long integer in a `Float` field is no longer rounded, `5` keeps its text, and a number past `f64` is written as a string of its text where it made a JSON list `Malformed`.
- A JSON path of more than `json::MAX_DEPTH` (64) keys is read to that depth: the miss its first 64 keys give, `WrongParentType` past a list or a scalar there, or `Malformed` past an object nested deeper.
- `LayerPlan::over` reads a JSON record that opens with a byte order mark as `Malformed`, as `open` does.
- `record::Xml::splice_text` refuses two edits of one empty element or one attribute as `Malformed`, where both landed or one was dropped. A keyed rule's quoted step, `Event["a.b"]`, now applies to `record::Xml`.
- `json::KeyIndex::read_tail_first` with no names reads the record forward, so text that isn't an object is an error and `{}` reads whole.

**Patterns:**

- `EMAILLOCALPART`, and so `EMAILADDRESS`, is the grok library's ECS definition: dot-separated runs of RFC 5322 `atext`, with no cap on the number of runs. It takes a local part led by a digit, of one character, or with `'`, `!`, `#`, `%` and the rest, and no longer takes `,`, `:`, `;`, `<`, a second dot in a row or a last dot. `a@b.co` and `o'brien@example.ie` now match whole.
- On the backtracking tier, a backreference to a repeated group whose content also repeats reads the group's last iteration, as the source language does. `^(?:(\d+)+,)\1$` now matches `12,2` and `^(a+)+\1$` matches `aaa`, where 0.4 folded the repeat into one iteration and missed both. Such a pattern can now reach the backtrack limit on a long line it doesn't match.
- grok's Oniguruma dialect reads `\x{41 42}` and `\o{101 102}` as `A` then `B`, with or without `(?x)`. 0.4 failed the build on both, except `\x{41 42}` under `(?x)`, which matched U+4142. A run Oniguruma rejects, such as `\x{41 zz}` or `[A-\x{43-45}]`, fails the build with `GrokError::CodePoints`.
- Under `(?x)` a space or `#` in an Oniguruma class is the character, and an `m` in any flag group, as in `(?im)`, sets whether `.` crosses a newline. 0.4 read both as Rust does.

## To 0.4

0.4 changes what some parse calls match and what scrub masks by default. Check each item against your code.

**Parse:**

- `field("a*b")` is a glob, and `field` takes a list of names. Escape `\*` and `\?` to match those characters literally ([parse.md](parse.md#the-driver)).
- `candidates` limits body detection as well as the top-level format.
- The body a final parser, a fallback or an `auto` hop's fallback hands on gets one implicit detection hop, with a budget of its own the size of the chain's. `detect_bodies: false` turns it off.
- A detection that runs out of budget adds a `DetectionDropped` trace step and counts in `grippo_parse_detection_dropped_total{plan}`.
- A syslog body is detected only with a valid `<PRI>`. A body with no PRI needs an explicit hop.
- Metric names start with `grippo_`, and parse counters carry a `plan` label. Update dashboards and alerts.

**Scrub builds:**

- A build fails when a rule or field path can't run. `Strictness::Lenient` leaves it out and lists it in `skipped()`. A rule gated on a file path is listed there in either mode and fails no build.
- A config with an unknown key fails to read.
- An `AND` allowlist with no regex or stopword fails the build.
- `grippo::scrub::config` and the hidden `grippo::parse::{Counter, counter, quoted_span, without_trailing_cr}` are no longer exported. `RuleConfig` and the other config types stay at `grippo::scrub`.

**Scrub masking:**

- Every value in a `headers` name/value list masks by default. Keep one with `except_fields(["<path>.headers.Host"])`, `<path>` being where the list sits in the record ([scrub.md](scrub.md#structured-records)).
- Exceptions match a key as the record writes it, so `headers.host` doesn't keep `Host`.
- A value under a credential name masks at any depth, and `passcode` is a credential word.
- A name holding `password`, `passwd`, `passphrase`, `pw`, `authorization` or `authorisation` as a whole word masks its value, as in `password_confirmation` and `user_pw_new`. A later word about the credential, as in `PasswordLastSet`, keeps it.
- Scrubbed as plain text, an XML element, SQL `IDENTIFIED BY` or a name/value object isn't read as a field. Text rules still match its contents, and field-name rules don't. Parse it first to apply them.
- In 0.4 a flag and its argument in a JSON string list aren't paired when the list is scrubbed as text, so parse the JSON first.
- A closed `"` or `'` stays around the mask in text: `token = "abc123"` becomes `token = "[MASK]"`, where 0.3 wrote `token = [MASK]` ([scrub.md](scrub.md#where-a-text-value-ends)).
- The `au-abn`, `au-acn`, `au-medicare` and `au-tfn` rules are gone, and naming one fails a strict build. A national id needs your own gitleaks-format rule.

**Python:**

- Options are keyword-only, and `strict` defaults to `True`, as in Rust.
- `scrub_value` takes a `max_nodes` budget.
- A list or dict that `max_strings` or `max_nodes` cuts partway comes back as `["<elided: N more items>"]` or `{"<elided>": "N more entries"}` with N its full length, and so does each list or dict holding it short of the record. 0.3 kept the items read before the cut. `max_strings` is 64 by default. `max_strings=None` lifts that limit and leaves `max_nodes` and `max_depth` in force.
- Reports return rows as named tuples.

See the [changelog](../CHANGELOG.md) for every change in each release.
