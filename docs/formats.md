# Stock formats

The parsers grippo ships, each a [`Parser`](parse.md#a-parser) to name in a chain. It is the Formats box drawn in [the architecture diagram](architecture.md).

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::format` | one `format-*` feature a format | `crates/grippo/src/sub/formats/format/` | `Formats` |

## The parsers

Each stock parser sits behind a feature. `format::Formats::stock()` holds `syslog`, `syslog_nopri`, `cef`, `leef`, `ndjson`, `gelf`, `hec`, `beats`, `cri`, `xml` and `kv` where a build has them, with [the decoders](parse.md#decoding-layers).

`auto` chooses among the parsers the tables below mark with a detection rule. `hec` and `beats` have one, but `auto` takes them only where a plan's `candidates` lists them, because their signatures read the whole of each JSON record, which a plan that wants neither shouldn't pay for.

### Log and event formats

Each row gives the feature, what `auto` detects it on, and what it reads.

| Name | Feature | Detected on | What it reads |
| --- | --- | --- | --- |
| `syslog` | `format-syslog` | `<PRI>` at the start, or a file's header | RFC 5424 and BSD RFC 3164 ([Syslog](#syslog)) |
| `syslog_nopri` | `format-syslog` | never | The same, for a line with no `<PRI>` |
| `cef` | `format-cef` | `CEF:` and seven pipes | The header and its `key=value` extension, escapes undone |
| `leef` | `format-leef` | `LEEF:` and five pipes | LEEF 1.0 and 2.0 ([CEF, LEEF and CRI](#cef-leef-and-cri)) |
| `cri` | `format-cri` | ` stdout F ` or a sibling, in the first 64 bytes | A container runtime log line |
| `ndjson` | `format-ndjson` | `{` at the start | One JSON object a record ([JSON records](#json-records)) |
| `gelf` | `format-gelf` | `{`, `"version"` and `"short_message"` | GELF 1.1 ([GELF, HEC and Beats](#gelf-hec-and-beats)) |
| `hec` | `format-hec` | `{` and `"event"`, where `candidates` lists `hec` | A Splunk HEC event |
| `beats` | `format-beats` | `{` and `"@metadata"`, where `candidates` lists `beats` | An Elastic Beats event |

### Text and field formats

These are named in a chain, except `xml` and `dissect`, which `auto` can find.

| Name | Feature | Detected on | What it reads |
| --- | --- | --- | --- |
| `xml` | `format-xml` | `<` and a name, `?` or `!` | One XML document ([XML documents](#xml-documents)) |
| `kv` | `format-kv` | never | `key=value` pairs ([Key=value lines](#keyvalue-lines)) |
| `logfmt` | `format-kv` | never | `kv` under the line reading ([logfmt](#logfmt)) |
| `csv` | `format-csv` | never | One RFC 4180 record an input ([CSV options](#csv-options)) |
| `dissect` | `format-dissect` | the literal its pattern starts with, when it has one | Fields between fixed delimiters ([Dissect](#dissect)) |
| `dissect`, from an access log format | `format-access` | as `dissect` | A web server's log format string, as a dissect parser |
| `uri` | `format-uri` | never | A URI reference's parts, as written |
| `query` | `format-query` | never | A query string or form body |
| `prometheus` | `format-prometheus` | never | A Prometheus or OpenMetrics text line |

`uri` writes a URI reference's `scheme`, `user_info`, `host`, `port`, `path`, `query` and `fragment`, as written.

### Cloud, config and binary formats

None of these is detected, so each is named in a chain.

| Name | Feature | Detected on | What it reads |
| --- | --- | --- | --- |
| `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3`, `aws_vpc_flow` | `format-cloud` | never | AWS load balancer, S3 and VPC flow log lines |
| `otlp` | `format-otlp` | never | One [OTLP](#otlp-protobuf) logs message an input |
| `ini`, `properties`, `dotenv` | `format-ini` | never | One config file an input: INI, Java `.properties` or `.env` |
| `yaml` | `format-yaml` | never | One YAML document an input |
| `toml` | `format-toml` | never | One TOML document an input |
| `http`, `headers` | `format-http` | never | An HTTP/1.x request or response, or an RFC 822 header block |
| `msgpack` | `format-msgpack` | never | One MessagePack map or array an input |
| `protobuf` | `format-protobuf` | never | One protobuf message an input |

The `yaml`, `toml`, `msgpack` and `protobuf` parsers name fields as `ndjson` names them, and `protobuf` reads its message by a descriptor set from config. The config and binary formats are in [their own section](#config-and-binary-layers).

`Formats::stock()` also builds `csv`, `dissect`, the cloud log parsers, `ini`, `properties`, `dotenv`, `http`, `headers`, `protobuf` and `otlp` from their settings ([the settings table](parse.md#format-settings)). The access log parsers, `logfmt`, `uri`, `query`, `prometheus`, `yaml`, `toml` and `msgpack` are built and registered by the caller.

`syslog` and `ndjson` are [Generic](parse.md#detection), so a Specific parser that fires on the same line wins: a GELF message under syslog parses as `gelf`.

`kv` is never picked by `auto`. Pairs of `name=value` have no marker that prose, a URL's query string and a shell command don't share, so a rule of thumb would parse lines that only look like pairs. Name it where a source sends them: `syslog > (cef, kv)` tries CEF on the message and then key=value.

## Syslog

`syslog` reads these forms:

- RFC 5424, with structured data as `structured_data.<id>.<param>`, and an element with no params as `structured_data.<id>`, empty.
- BSD RFC 3164.
- Cisco's origin id before the header, as the `hostname`, when `cisco` is on.
- The shorter header some senders write after the version.

`auto` takes syslog on a `<PRI>` at the start, or on a file's header whole: `Mmm dd hh:mm:ss host tag:`. The message goes on as a body. `syslog_nopri` reads the same, and any line with no `<PRI>` that starts with a timestamp the BSD reader knows and has a space, or `:` and a space, after it.

A hostname is read only after a timestamp. `<14>Application started successfully` has none: the first word is the message's, as Python's `SysLogHandler` sends a line. A zone name after the timestamp is the `timezone` field, and the tag after it is the app name. `UTC` in `Mar  1 00:04:11.123 UTC: %SYS-5-CONFIG_I: ...` is one, as Cisco IOS writes it under `show-timezone`. The names read are `UTC`, `GMT` and the common zone abbreviations.

`facility` and `severity` are codes, `20` and `5`. `Syslog::new().levels(Levels::Names)`, or `levels: names` in its settings, writes the names receivers write instead, `local4` and `notice`, from `syslog::FACILITIES` and `syslog::SEVERITIES`.

- `facility_name`, `severity_name`, `facility_code` and `severity_code` map them both ways.
- `severity_word` gives the long form GELF receivers use, `informational` for 6.
- `split_pri(pri)` gives a PRI's `(facility, severity)` and `join_pri(facility, severity)` goes back, both as `facility * 8 + severity`.
- A PRI over 191, a facility over 23 or a severity over 7 is a `PriError`, never masked into range.

Detecting a file's header or a line with a `<PRI>`, which checks its hostname, adds little to a line ([the detection figures](benchmarks.md#detecting-a-format)).

## Syslog without a PRI

A file or a relay often holds syslog with its `<PRI>` gone. `syslog` takes such a line only as rsyslog writes it to a file: a month-name timestamp with seconds, a hostname, then a tag ending in `:` or a nested format. The tag holds no space and no `=`. That much is safe to detect. It still reads `Jan 15 09:00:01 ERROR main: lost` as a host called `ERROR`, because nothing in the line says otherwise. A chain's body detection finds syslog only by its `<PRI>`, so a body holding such a line needs `syslog` named after the hop that hands it on.

Every other line with no `<PRI>` is `syslog_nopri`'s, and you name it: an ISO 8601 timestamp, a device's `host key=value` line, a timestamp and a `:` with no host. An application's own log line starts the same way, so `auto` never picks it. Write `syslog_nopri > auto` for a source you know is syslog. Neither parser invents a `pri`, `facility` or `severity` the line didn't have.

## Cisco headers

Cisco headers carry more, and `syslog` reads them only when asked, with `cisco: true` in its settings or `Syslog::new().cisco(true)`. The check for Cisco evidence costs every line that opens like one of these headers, which is too much for a reader that is on for everything. Without it a Cisco line reads as plain RFC 3164. With it:

- IOS opens with a sequence number, `81: `, written as `sequence`.
- A relay's counter before it makes two numbers, `24: 000024: `, written as `counter` and `sequence`, and the second has three digits or more.
- A time of day with no date after them, `02:18:37`, is the `timestamp`, and the record has no date field.
- IOS XR names the node and the router before the timestamp and the task after it. In `RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[65710]: %SYS-5-CONFIG_I : ...` the `node` is `RP/0/0/CPU0`, the `hostname` `router`, the `appname` `config` and the `procid` `65710`.
- A relay's counter may lead a router and its task with no timestamp, `326: ROUTER-TEST TELNETD_[65778]: `, and before an XR node it is the `counter`.
- A line with a time of day, a lone number or a node id alone before its text stays whole.

A Cisco `%LINK-5-CHANGED:` code or a whole Huawei `%%01MOD/4/BRIEF(l):` code is never the hostname or the `appname`, with `cisco` on or off, because RFC 3164 4.1.3 has a TAG alphanumeric: it opens the message. Any other word that starts with `%` or `%%`, `%worker:` or `%%weird:`, is a tag like any other.

The origin id, the second counter, the time of day, the XR node and a router with its task are read only with Cisco evidence. Evidence is a `*` or `.` clock marker before the timestamp, or a `%FACILITY-SEVERITY-MNEMONIC:` code, with a severity from 0 to 7, opening the message. Without it the header is plain RFC 3164, so `su: Nov 14 08:30:56 login failed` is the tag `su` and a message.

## CEF, LEEF and CRI

Each of the three has its own escapes and header:

- CEF reads the header and its `key=value` extension, escapes undone. In an extension value `\\`, `\=`, `\n` and `\r` are the spec's escapes. So a Windows path or `DOMAIN\user` sent with one backslash reads its `\n` and `\r` as line ends, and the sender writes `\\`.
- LEEF 1.0 is tab-separated. LEEF 2.0 uses the separator its header gives: one character, or its code point as `xH` to `xHHHH`. A 2.0 header whose sixth field holds `=` has left the separator out, and a tab separates the attributes. With `ESC` as the separator, the attributes are read as written, colour codes and all.
- CRI is a container runtime log line. `auto` takes it on ` stdout F `, ` stdout P `, ` stderr F ` or ` stderr P ` in the first 64 bytes, with `:` allowed after the flag, as in `F:tag`. It sets `partial` for a `P` line and `tags` for any `:` tags after the first. The message goes on as a body.

A CEF or LEEF line with terminal colour codes, as `grep --color` or a log viewer writes them, reads as the line without them, and `auto` and `syslog` take it on a marker that follows some. Syslog reads a header that follows some too.

A CEF or LEEF line is no match when its header doesn't end in the first 16 KiB, colour codes aside, or takes more than 16 KiB of codes.

## GELF, HEC and Beats

GELF 1.1 makes `version`, `host` and `short_message` mandatory.

- `host` must be a string with something in it, however its key is spelled. `auto` goes on to the next candidate for a message without one, and `allow_missing_host: true` takes a message with no usable `host`.
- A message with two `host` keys is judged on the first, which is the one a lookup finds.
- Additional fields are written without their leading `_`, except one named for a GELF field: `_host` stays beside `host`.
- It reads as `ndjson` reads a record, 64 levels deep.
- `auto` finds a message by the literal keys, so one that spells `version` or `short_message` with a JSON escape needs `gelf` named in the chain.

A Splunk HEC event has `event` and at least one more key, every key one of `time`, `host`, `source`, `sourcetype`, `index`, `fields` and `event`.

- `auto` leaves any other object to the next candidate, `ndjson` among them. A plain log whose keys are a subset of those with `event` and one more is read as HEC, so a transport that knows its input names the parser.
- An object `event` has its keys at the root with no `event.` in front. A string or number `event` is `message` and goes on as the body, so a syslog or CEF line inside it is read next. Any other kind of `event` is written under `event` as `ndjson` writes it.
- `host`, `source`, `sourcetype`, `index` and `time` are written at the root, `time` under HEC's own name. `fields` is flattened to the root with no `fields.` in front. An app that wants `timestamp` for `time` renames it.
- Fields come out in the order the record holds its keys. A name already written is not written again: a key of the event wins over the envelope's, and between the envelope's own keys the first in the record wins.
- It reads as `ndjson` reads a record, 64 levels deep, in one pass. A record whose names one pass can't settle, such as `fields` beside an event that is an object, is read again with the event first.
- `auto` finds an event whose `event` key is spelt with a JSON escape too.
- A transport that knows its input is HEC sets `lenient: true` ([`hec::HecConfig`](parse.md#format-settings)). Any object with an `event` is then HEC, `event` alone is enough, and a key outside the envelope, such as `channel`, is read past and writes nothing. `auto` never takes a lenient parser.

An Elastic Beats event has an `@metadata` object that holds a `beat` key.

- `auto` goes on to the next candidate for an object whose `@metadata` has none.
- It is written as `ndjson` writes it, names unchanged and `@metadata` kept, and a string `message` goes on as the body.
- `auto` finds an event whose `@metadata` key is spelt with a JSON escape too.

## Dissect

`dissect` reads fields between fixed delimiters, with skip, right padding, append and reference pairs (`%{*k}` names a field, `%{&k}` fills it), from `DissectConfig`. Append order (`/n`) is rejected.

`format::access::nginx` and `apache` turn a web server's log format string into a dissect parser. nginx's `$name` and `${name}` are one field. Apache's `%t` is the time between the brackets Apache writes, `%%` is a `%`, and a directive it doesn't translate is an `AccessError`.

## Key=value lines

`kv` reads each pair where it sits and skips what isn't one. These settings change that:

| Setting | Default | What it does |
| --- | --- | --- |
| `extra_quotes` | - | More quote characters, each closed by itself: `'` beside `"` |
| `reading` | `pairs` | `line` reads whole, `elasticsearch` as that processor does |
| `whitespace` | `lenient` | `strict` starts a value straight after the separator |
| `escapes` | `basic` | Under `line`, the backslash escapes quoted text undoes |
| `trim_cr` | `false` | Drops the `\r`s that end the record before it reads |
| `pair_pattern` | - | A regex between pairs in place of `pair`: linear-time under `pairs`, Java's under `elasticsearch` |
| `separator_pattern` | - | A regex for the key-value separator, read as `pair_pattern` is |
| `next_key` | `false` | A delimiter counts only before a key and separator |
| `escape` | - | A delimiter after an odd run of this byte doesn't count |
| `strip_brackets` | `false` | Under `elasticsearch`, takes brackets and quotes off a value |

- `KvConfig` also sets the quotes and the delimiters, one byte or several such as `::`, and `standalone` reads a bare key as `true`.
- Under `reading: line`, a line that isn't pairs is `ParseError::Malformed` with nothing written. With `whitespace: strict`, `a= 1` gives `a` empty and `1` is the next key.
- `escapes` is `basic` for `\n`, `\\` and `\"`, or `go` for what Go's `strconv.Quote` writes, as [logfmt](#logfmt) reads it. `go` under `pairs` fails `Kv::from_config` with `KvConfigError::EscapesReading`.
- `trim_cr` suits a line split at `\n` that leaves the `\r`s: `user=svc result=ok\r` gives `result` = `ok`, and `a="x"\r` reads the quoted value. The whitespace pair takes every `\r` as a delimiter already, and plain text under `line` loses it as `str::trim` does.
- `pair_pattern` takes a pattern such as `,\s*`. Under `pairs` lookaround and backreferences are refused, and `elasticsearch` reads [Java regexes](#the-elasticsearch-keyvalue-reading). It needs `format-kv-patterns`.
- `separator_pattern` runs a key to its first match, and a pair delimiter before that leaves the key no value.
- `next_key` counts a delimiter only where a key and its separator follow it, the key bytes that can't start either delimiter. With pair `P` and separator `=` it reads as `P(?=[^p=]+=)`, `p` the first byte of `P`. So `, ` splits Dovecot's `user=a, b, rip=1` at the second comma only. The pair delimiter's matches must all be one length, and it needs `format-kv-patterns`.
- `escape` set to `\` with `pair` `,` keeps RFC 4514's `CN=Smith\, John` whole. `\\,` is an escaped backslash and then a delimiter, which the lookbehind `(?<!\\),` gets wrong. It needs `format-kv-patterns`.

## The key=value line reading

Under the `kv` line reading:

- Keys quote as values do. A closing quote counts only before the next delimiter or spaces and tabs to the end, else the text reads plain, quotes kept: `a="open` gives `"open`.
- Inside quotes the `escapes` set is undone. Any other backslash stays.
- Plain text runs to the next delimiter, trimmed as `str::trim` trims. With `standalone` off a key runs to the next separator: `a b=1` gives `a b` = `1`.
- `pair` unset is one space, which takes a run of spaces. One that starts with a space, such as ` | `, matches as written, and any other takes the spaces before it.
- A bare key is `true` only where the line gives it no value, written once after the values: `Cc Cc:"bob"` gives `Cc` = `bob`.
- Input that isn't UTF-8 reads with U+FFFD for each broken sequence, every value copied.

A `KvConfig` with `reading: KvReading::Line`, `extra_quotes: "'"` and `standalone: true` reads `a='x y' b=2 flag` as `a` = `x y`, `b` = `2`, `flag` = `true`.

`Kv::pairs(line)` returns the pairs of a line in order as a key and a value, with the quotes and escapes undone, for a caller with no sink. It reads as `parse` does under the same settings, and a bare key under `standalone` has the value `true`.

`Kv::write_into(fields, &mut out)` is the reader's inverse. It appends `name=value` pairs, joined by the pair delimiter, using the same `KvConfig`.

- A value is quoted where it would otherwise split or trim: it holds a delimiter, the separator, a quote, whitespace or a backslash, or it is empty.
- The record is read back before it is kept. A key that is empty or holds a delimiter, or a value the line reading can't quote (not UTF-8), gives `KvWriteError::Unreadable` with `out` as it was.
- Its `field` is one that doesn't read back, the first the check reached, and an earlier field can differ too.
- A bare key is never written: a flag goes out as `flag=true`.

Delimiters match between quote bytes on the linear-time regex [tiers](strmatch.md#tiers), and one that is escaped or fails `next_key` is tried again a byte on, as a lookaround regex would. A record's searches may do 64 times its length in logical work, plus a constant per search for vectorised read-ahead, and past that it fails with `ParseError::Limit`. Lookaround or a backreference is `KvConfigError::Backtracking`, and a pattern that can match no bytes is `KvConfigError::EmptyMatch`. `grippo::parse::EditSink` trims, unbrackets, filters and prefixes the fields any parser writes.

## The Elasticsearch key=value reading

`reading: elasticsearch` splits a line as the Elasticsearch `kv` processor does, so a pipeline ported from it gives the same fields. `pair` is its `field_split` and `separator` its `value_split`, as literal text. Where the processor's setting is a regex, `pair_pattern` and `separator_pattern` take it. One of `pair` and `pair_pattern` must be set.

- The line splits on `pair`, and each part once on its first `separator`: `a=b=c` gives `a` = `b=c`. A match at the start leaves an empty first part, a line with none is one part, and the empty parts at the end are dropped, as Java's `String.split` has it.
- A part with no separator, an empty part before another, and an empty line are `ParseError::Malformed` with nothing written, where the processor fails the document. `,` and `,,` give no pairs and are no match.
- There are no quotes, escapes or bare keys: `a="x,y"` with `,` fails at `y"`. `standalone`, `quote`, `extra_quotes`, `whitespace: strict`, `escapes: go`, `next_key` and `escape` fail `Kv::from_config` with `KvConfigError::ElasticsearchReading` or the error the setting has under `pairs`.
- A key is written as it stands, so `a.b` is the field path `a.b`, and a pair with an empty key writes nothing. The processor fails a kept empty key, and a pair that `include_keys` drops never gets that far.
- A value is text as written, with nothing trimmed. A line that isn't UTF-8 reads with U+FFFD for each broken sequence.
- `Kv::write_into` and `escape_value` write no quotes here and refuse a value that holds `pair`. A record is written with the literal `pair` and `separator`, and refused where the patterns don't read it back.

`pair_pattern` and `separator_pattern` are read as Java reads a regex: `\s`, `\w` and `\d` are ASCII, and `(?i)` folds ASCII only. They need `format-kv-patterns`, and a pipeline's pair delimiter such as `, (?=[^,=]+=)` or `(?<!\\),` runs as written:

- Lookbehinds go at the start and lookaheads at the end. Lookaround anywhere else, an anchor, a backreference, or a `|` beside lookaround is `KvConfigError::ElasticsearchPattern`.
- A lookbehind needs a longest match. A lookahead after a match of several lengths, such as `\s+(?=\w+=)`, must be the one positive lookahead, because Java takes a shorter match when a lookahead fails.
- A candidate that fails its lookaround is skipped and the search goes on a character later, as Java's `find` does. A lookbehind or lookahead reads no further than the part a `value_split` splits.
- A record's searches may read 64 times its length, as under `pairs`, and past that it fails with `ParseError::Limit`.

`grippo::parse::EditSink` takes the processor's other options:

| Processor | `FieldEdits` |
| --- | --- |
| `trim_key`, `trim_value` | the same |
| `include_keys`, `exclude_keys` | `include`, `exclude` |
| `prefix` | `prefix` |
| `strip_brackets` | `KvConfig::strip_brackets`, set on the reading |

A key is trimmed, kept or dropped, then prefixed, in the processor's order. It puts `trim_key` and `trim_value` in a regex character class, where `]`, `\` and `^` mean what they do there, and `FieldEdits` trims each character as itself.

`KvConfig::strip_brackets` is the processor's: a value loses a leading `(`, `[`, `<`, `"` or `'` and a trailing `]`, `)`, `>`, `"` or `'`, each alone, before `trim_value` trims it. So `(x`, `x)` and `"x"` give `x`, `{x}` stays, and `a]` followed by a final line break loses the `]` and keeps the break, as Java's `$` has it. It reads under `elasticsearch` only, and any other reading refuses it with `KvConfigError::StripBracketsReading`. `FieldEdits::strip_brackets` is another rule on every other parser: one matching pair of `()`, `[]`, `{}` or `<>` after the trim. `target_field` and `ignore_missing` belong to the pipeline.

## logfmt

`Kv::logfmt()` reads a line as logfmt, the `key=value` pairs Go's `slog` text handler and most logfmt libraries write. It is `KvConfig::logfmt()` under the line reading above, with `whitespace: strict`, because a logfmt writer puts nothing around the `=`:

- `level=info msg="hello world"` gives `level` = `info` and `msg` = `hello world`.
- Inside quotes the escapes Go's `strconv.Quote` writes are undone: `\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, a byte as `\xNN` and a character as `\uNNNN` or `\UNNNNNNNN`. `\x` bytes that aren't UTF-8, and a `\u` or `\U` that names no character, read as U+FFFD. Any other backslash stays, and so does an escape short of its hex digits.
- `'` quotes as `"` does, so `a='x y'` gives `x y`.
- A bare key is `true` unless the line gives it a value: `debug level=warn` gives `debug` = `true`.
- `a=` and `a=""` give `a` empty, and so does `a= b=2` before `b`, where a lenient reading would give `a` the value `b=2`. A key written twice is a list.
- A blank line is `ParseError::Malformed`.

## Query strings

`query` reads `application/x-www-form-urlencoded`, a URL's query or a form body, as the WHATWG URL standard does. `uri > field("query"):query` reads a URL's query pairs as `query.<name>`.

- Pairs split on `&`, a pair on its first `=`: `a=b=c` gives `a` = `b=c`, and `flag` gives `flag` empty.
- Names and values are percent-decoded with `uri::percent`: `+` is a space, a `%` without two hex digits stays as written, and bytes that aren't UTF-8 are U+FFFD.
- A name written twice is a list: `tag=a&tag=b`. A pair with an empty name writes nothing, and an input with no pair is `NoMatch`.
- A value with nothing to decode is borrowed from the input.

## Prometheus text

`prometheus` reads one line of the Prometheus text exposition format, or of OpenMetrics text where that is a superset of it.

- A sample writes `name`, `labels.<label>`, `value` (hinted `Float`) and `timestamp` (`Int` in milliseconds, or `Float` for OpenMetrics seconds): `http_requests_total{code="200"} 1027 1395066363000`.
- A label value has `\\`, `\"` and `\n` undone, and is borrowed when it has none. A metric or label name may be quoted, as for a UTF-8 name: `{"my.metric", "my.label"="x"} 1`.
- An OpenMetrics exemplar after ` # ` writes `exemplar.labels.<label>`, `exemplar.value` and `exemplar.timestamp`.
- `# HELP`, `# TYPE` and `# UNIT` write `name` and `help`, `type` or `unit`. A blank line, `# EOF` and any other comment are `NoMatch`.
- A value or timestamp that isn't a number, a `# TYPE` naming no type the formats define, or text after a sample is `ParseError::Malformed`, with nothing written.

`PrometheusReader` reads a stream a line at a time and keeps what its directives said about the last family named, as `W3c` keeps `#Fields:`. A sample of that family, by its name or one of its type's suffixes (`_bucket`, `_sum`, `_count` for a histogram), also gets `type`. The help and unit stay on `reader.family()`, so a sample copies nothing.

`reader.sample(line)` is `line` for a caller with no sink. It returns a `PrometheusSample`: the `name`, the `labels` in order, the `value` and `timestamp` as `f64`, and the family's `kind`. A directive updates `family()` and returns `None`, and an exemplar is read and left out.

## Cloud logs

`format::cloud::CloudLog` names the space-separated fields of AWS's log lines by position. A value is quoted or bracketed where AWS writes it so, and is written without them. `-` is written as it is. A quoted value ends at a `"` followed by a space or the line's end.

| Parser | Constructor | Reads | Required through |
| --- | --- | --- | --- |
| `aws_alb` | `CloudLog::aws_alb()` | Application Load Balancer access log | `ssl_protocol` |
| `aws_nlb` | `CloudLog::aws_nlb()` | Network Load Balancer TLS access log | `tls_protocol_version` |
| `aws_elb` | `CloudLog::aws_elb()` | Classic Load Balancer access log | every field |
| `aws_s3` | `CloudLog::aws_s3()` | S3 server access log | `version_id` |
| `aws_vpc_flow` | `CloudLog::aws_vpc_flow()` | VPC flow log, the default fields | every field |

For a custom VPC flow format, `CloudLog::aws_vpc_flow_format(format)` takes the `${field}` names, writes `-` as `_` and wants every field a line holds.

In config the name picks the layout, and `aws_vpc_flow`'s settings take the custom format as `format`, as `CloudLog::from_config(name, &CloudLogConfig)` does.

AWS adds fields at the end of these lines and says to ignore what you don't expect. So a line shorter than the layout writes the fields it has, and fields past the last name are dropped. A dissect pattern can't do that, because it has to consume the whole line. AWS's own ALB log examples hold fewer fields than the layout documents. CloudFront's standard logs are W3C extended logs, which `format::w3c` reads.

## Numbers

Most parsers write a number as the text it read, with an `Int` or `Float` hint. It is text until the sink asks. `yaml`, `msgpack`, `toml` for integers in another base, `protobuf` and the `http` status write native numbers instead. `value.number()` reads the text under an `Int` or `Float` hint as `grippo::number::Number::Int(i64)`, `Number::UInt(u64)` or `Number::Float(f64)`, and gives `None` where it won't, so the sink keeps the text. It is the `Exact` reading under a hint. Both readings are set beside every conversion in [the number readings](convert.md#number-readings):

- An `Int` hint reads a sign and digits as `Int`. `007` is 7 and `-0` is 0. Past `i64::MAX` it is `UInt`, which a signed column has to handle. Past `u64` it is `None`: a 20-digit id is never rounded.
- A `Float` hint reads any decimal as the nearest `f64`, so a grok `%{NUMBER:took:float}` is a float for `3` and for `3.5`. A value that rounds to an infinity is `None`.
- `1.5` under an `Int` hint, `inf`, `nan`, hex, and text under any other hint are `None`.

The hint says whole or float, never the spelling. A store that must be exact keeps the bytes.

A sink that reads every value pays for each number it reads, so a record that is mostly numbers costs it most.

## JSON records

`ndjson` reads one JSON object in one pass and writes each field as it reaches it.

- A nested key joins its parents with `.`.
- An array of two or more scalars writes each element under the array's key.
- `null` writes nothing.
- Any other array is one field of its text, hinted `Json`: one element or none, or an object, array or `null` among them, since names alone can't keep those elements apart. So `{"a":[{"x":1},{"y":2}]}` gives `a` = `[{"x":1},{"y":2}]`, and `a.x` is no match.
- An empty object below the root is one field of its text, such as `{}`, hinted `Json`.
- An empty key, or one holding `.`, `[`, `]` or `"`, is quoted, `["a.b"]` ([field names](parse.md#field-names)).

Reading it:

- A number arrives as the text the record held: `1.50`, `-0`, a 40-digit integer. It's hinted `Float` with a `.` or an exponent and `Int` otherwise, so nothing is rounded. A number past `f64` or `u64`, such as `1e400`, is kept as written. A sink that wants a typed value calls `value.number()` ([Numbers](#numbers)).
- A string or key is borrowed from the input unless it holds an escape. A lone surrogate escape such as `\ud800` is `Malformed`.
- A `{` followed by anything but a key or `}` isn't JSON. The parser returns `NoMatch`, so another parser can take the line.
- A record that fails anywhere writes nothing. Of the three errors, `Limit` beats the other two:
  - `Limit` is a record that nests past 64 containers (the root object counted, where `serde_json` takes 128) or whose names pass their budget, cut short or not.
  - `Incomplete { len }` is a record whose root object never closes, read by its brackets and quotes, so it's refused unread. `len` is the input's length.
  - `Malformed { offset }` is the byte where the JSON library stopped, in a record whose root closes.
- The names a record writes are bounded: past the larger of 1 MiB and 16 times the record's size in name bytes, the record is `ParseError::Limit`.
- A record's size is the caller's bound: framing's `max_bytes`, or the transport's frame limit.

sonic-rs reads the record on x86_64 and aarch64, and serde_json on every other target. Both write the same fields.

## JSON record options

`Ndjson::new().arrays(Arrays::Json)` writes an array whole instead: one field under its key, its text as the record holds it, hinted `Json`, for a store that keeps an array in one column.

- `Arrays::JsonCompact` writes it as `serde_json` writes the parsed array: no whitespace, `serde_json`'s number and escape forms and its key order, so `[1, 2.50]` is `[1,2.5]`. That parses and copies each array again.
- `.nulls(Nulls::Keep)` writes a `null` as the field `null`, hinted `Json`.
- `.objects(Objects::Json)` does the same for an object below the root, so `{"h":{"a":1}}` gives `h` = `{"a":1}` and not `h.a`. `Objects::JsonCompact` rewrites it as `JsonCompact` does an array.
- Under either, two or more objects in an array are written each under the array's key, as scalars are.
- So `{"a":[1,2],"n":null}` with `arrays: json` and `nulls: keep` gives `a` = `[1,2]` and `n` = `null`.

## XML documents

`xml` reads one document in one pass over quick-xml's events. `auto` takes a document that opens with `<` then a name, `?` or `!`, after an optional byte order mark. `<Event><System><EventID Qualifiers="0">4624</EventID></System></Event>` writes `Event.System.EventID.@Qualifiers` and `Event.System.EventID`.

- An element's own text is one value, written when the element closes and never trimmed. White space between child elements writes nothing. A repeated name is written again.
- A value is borrowed from the input unless it was put together: a reference resolved, or text either side of a child joined.
- Namespace prefixes and `xmlns` declarations are dropped. A name holding `.` is quoted, so `<a.b>` writes `["a.b"]` where `<a><b>` writes `a.b`.
- `Xml::from_config("xml:events", &config)` takes `keyed` rules: `{ path: "Event.EventData.Data", attribute: "Name" }` names each `Data` element by its `Name` value, so `<Data Name="user">bob</Data>` writes `Event.EventData.user`.
- It isn't a validating parser. It checks UTF-8, end tags, comments, one attribute name an element, one root with only white space outside it, and every reference.
- A reference names a character as XML 1.1 allows one, so `&#x1;` in a command line reads, and `&#0;`, a surrogate, U+FFFE and U+FFFF don't. A control character as a raw byte reads too.
- A `<!DOCTYPE>` is rejected, so no entity is ever defined.
- A document that fails anywhere writes nothing. Nesting past 64 elements, more than 256 attributes on one, or names past the JSON parser's budget is `ParseError::Limit`.

`xml::to_records` is the tool for a document that holds many records, a SOAP envelope or another encoding ([the XML page](xml.md)).

## CSV options

By default `CsvConfig` reads RFC 4180 strictly and drops a byte order mark. These settings change how a record reads:

| Setting | Default | What it does |
| --- | --- | --- |
| `quoting` | `strict` | `lenient` reads a broken quote as csv-core does |
| `ragged` | `kept` | `error` fails a record whose field count differs |
| `strip_bom` | `true` | Drops a UTF-8 byte order mark at the start of an input |
| `strip_nul` | `false` | Drops every NUL byte before the record splits |
| `trim` | `none` | `headers`, `fields` or `all` drops whitespace |
| `skip_initial_space` | `false` | Drops the spaces that start each field |
| `dialect` | `standard` | `elasticsearch` reads padding and trim as Elasticsearch's `csv` processor does |

- `quoting: lenient` reads `"a"b,c` as `ab` and `c`, and a quote still open at the end runs the field to there. Under `strict` both are a `CsvError`.
- `ragged: error` fails a record with more or fewer fields than the header. It needs a header, or `header_row` in a reader.
- `CsvConfig` also sets the delimiter, the quote and the header, and `columns` names a column past the header: `column_<n>` from 1 (the default) or `col_<n>` from 0.
- `strip_bom` drops the mark at the start of a reader's stream too, split across chunks or not. One later in the stream is text.
- `strip_nul` is rejected by a `CsvReader`, as it frames records before they split.
- `trim` drops the whitespace after unquoting, as `str::trim` drops it. `headers` is a header row's names, `fields` is other records' values.
- `skip_initial_space` reads as Python's `skipinitialspace` does, so a quote after the spaces opens the field: `1970,  73, "Hi, Mom!"` is `1970`, `73` and `Hi, Mom!`. RFC 4180 counts the spaces as text, so by default the last two are ` "Hi` and ` Mom!"`. A reader splits records the same way.
- `dialect: elasticsearch` drops a space or tab before an opening quote and between a closing quote and the delimiter, so `a, "b,c" ,d` is `a`, `b,c` and `d`. `trim` then drops the spaces and tabs around an unquoted value, and a quoted value keeps what is inside its quotes. Without `trim` an unquoted value keeps its padding. The delimiter is never padding, so a tab-separated `a\t\tb` has an empty middle field. It can't be set with `skip_initial_space`.
- Python's `csv` module is the reference for every delimiter: under a space one, a run of spaces is one delimiter. A space quote with `skip_initial_space` is rejected at build.

`Csv::record` reads one input as one record and returns its field count, or a `CsvError`:

- `Unclosed` and `AfterQuote` hold the byte offset in the input as given, NUL bytes and the mark counted. `Columns` holds both counts.
- The messages are "a quoted field is not closed", "text follows a closing quote" and "expected 3 fields, got 2".
- A record that fails writes no field. Line ends after the record outside quotes are dropped, and an empty input is no record, 0.

A delimiter or quote that is `\n` or `\r` is `CsvConfigError::Separators` for `Csv` and `CsvReader` alike.

`Csv::first_record` reads the first record of a longer input and leaves the rest. Blank lines before it are skipped, and a quoted field in it may hold line ends, so `a,b\nc,d` gives `a` and `b`.

`parse` and `CsvReader::parse` give the same answers, with a `CsvError` as `ParseError::Malformed`.

## CSV streams

`csv` takes one record an input. CSV that arrives in chunks, a file or a body read block by block, goes through a `CsvReader`, one a stream. `frame` appends each record a chunk finishes, `parse` writes a record's fields, and `finish` releases the last record at the end of the stream:

```rust
use grippo::format::csv::{ColumnNames, CsvConfig, CsvReader};
use grippo::parse::Fields;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = CsvConfig::default();
    config.header_row = true;
    config.columns = ColumnNames::Col0;
    let mut reader = CsvReader::from_config(&config)?;
    let mut records = Vec::new();
    for chunk in [&b"a,b\n\"x"[..], b"\ny\",2\n"] {
        reader.frame(chunk, &mut records)?;
    }
    reader.finish(&mut records)?;
    let mut row = Fields::new();
    reader.parse(&records[0].bytes, &mut row)?;
    // a = "x\ny", b = "2"
    Ok(())
}
```

- A record ends at `\n`, `\r\n` or `\r` outside quotes, so a quoted field can hold line ends and run across any number of chunks. A blank line is no record.
- After `frame` returns an error the stream is over: each chunk after it is refused with `ParseError::Malformed` until `finish` ends it.
- A record a chunk holds whole is borrowed from it. Only the record still open at a chunk's end is held, copied into one buffer that becomes the record.
- `max_bytes` (1 MiB) bounds every record, held or not. Past it `frame` returns `ParseError::Limit`, so the reader never holds more. The same input gives the same records and errors however it's split.
- With `header_row` the first record names the columns. It can't be set beside `header`, and `Csv::from_config` rejects it, because one input can't say whether it's the first. A name is the header as RFC 4180 reads it, written as [the field names](parse.md#field-names) have it, so `say "hi"` is `["say \"hi\""]` and `grippo::path::keys` gives the header back.
- `read_all(input, |fields| ...)` reads a stream held whole in memory in one call: the same as `frame`, `finish` and `parse` of every record, with the header row read first. Nothing is handed on from a stream that doesn't frame, and the reader is ready for the next stream either way.
- A column past the header gets its `columns` name, counted from the row's start, and a short row writes fewer fields.
- A broken record, text after a closing quote or a quote still open at the end of the stream, still comes out as a record, and `parse` returns the one-record parser's `ParseError::Malformed` for it. A broken header row is `frame`'s or `finish`'s error. Under `lenient` neither is broken: both read as csv-core reads them.
- An error ends the stream and drops what the reader held. After `finish` the next chunk starts a new stream, its first record the header again, and the records `finish` released still parse under the old names.

## W3C extended logs

With `format-w3c`, `format::w3c::W3c` reads a web or proxy server's extended log one line at a time.

- A `#Fields:` line names the columns, and any other `#` line is a directive that writes nothing.
- A record's values split on ASCII whitespace, with `-` written as an empty field.
- A value in `"` may hold whitespace, `""` in it is a quote, and a quote that never closes is an ordinary byte.
- A record before any `#Fields:` line is `W3cError::NoFields`, and one with a different count of values is `W3cError::Columns`, with nothing written.

The names belong to one file, so keep a reader per file. `names()` and `W3c::with_names` save and restore them for a reader that picks the file up again, and `W3c::from_config` takes them from a `W3cConfig`'s `names`. A reader holds that state from line to line, so it is no parser and no chain names it.

## Config and binary layers

These formats run once a file or a message, or they're binary. Each is behind its own feature, off by default, and is named in a chain like any parser. Which of them `Formats::stock()` builds is in [the parser tables](#the-parsers).

| Parser | Built with | Crate |
| --- | --- | --- |
| `ini`, `properties`, `dotenv` | `Ini::new(IniSyntax)` | configparser for INI, a line scan for the rest |
| `yaml` | `Yaml::new()` | noyalib |
| `toml` | `Toml::new()` | toml |
| `http`, `headers` | `Http::new(HttpKind::Message)`, `HttpKind::Headers` | httparse |
| `msgpack` | `Msgpack::new()` | rmpv |
| `protobuf` | `Protobuf::new(descriptor_set, "acme.v1.Event")?` | prost-reflect |
| `otlp` | `Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord")?` | prost-reflect, with the OTLP logs schema built in |

- Pass `IniSyntax::Ini`, `IniSyntax::Properties` or `IniSyntax::Dotenv` to `Ini::new`.
- `ini` writes a key under `[section]` as `section.key`, and one before any section as `key`. Keys keep their case, `=` or `:` splits a pair, a key with no value writes nothing, and the last of a repeated key wins. Values are copied.
- `properties` follows Java's reading. `=`, `:` or white space ends a key, `#` or `!` opens a comment line, a trailing `\` joins the next line, and `\t`, `\n`, `\r`, `\f` and `\uXXXX` are undone. `server.port` writes `["server.port"]`.
- `dotenv` reads `KEY=value` lines, with `export` allowed in front. Single quotes keep the text as written, double quotes undo `\n`, `\r`, `\t`, `\\`, `\"` and `\$`, and a bare value runs to a `#` comment that follows a space. `$NAME` stays as written, because nothing reads the host's environment.

## YAML, TOML, MessagePack and protobuf

The tree formats, YAML, TOML, MessagePack and protobuf, name fields as `ndjson` does: a nested key joins its parents with `.`, a list is written as `ndjson` writes an array, an empty map below the root is `{}`, a null value writes nothing, and an empty key, or one holding `.`, `[`, `]` or `"`, is quoted. They hold `ndjson`'s bounds: 64 containers deep, the root counted, and the name bytes a document may write. A document that fails anywhere writes nothing.

- `yaml` reads YAML 1.2. An alias expands up to 1,024 times, and noyalib bounds its node and event counts, past which the document is `ParseError::Limit`. An integer is written in decimal and a float in its shortest form. It takes one document an input: split a stream with `multi_line` framing and `start: "---"`. A second document in one input is `Limit`, and a document that is neither a map nor null is no match. A null or empty document is `Done` with no fields.
- `toml` writes a table's keys in key order. `[[server]]` tables are one field, `server`, the tables' JSON text. Hex, octal and binary integers are written in decimal, a date or time is hinted `Timestamp`, and `inf` and `nan` are text.
- `msgpack` borrows strings and binary values. A number or boolean key is written as its text, and an extension value as its data bytes. A top-level array writes each element under its index, so Fluent Bit's `[time, {record}]` is the fields `[0]` and `[1].log`, and a list inside the array is one JSON field as it is in a map. Bytes after the map or array are `Malformed`, as is the reserved marker 0xc1 anywhere a value starts, and nesting past 64 containers, the root counted, is `ParseError::Limit`. `auto` never picks it. A transport that chooses a decoder before it has a chain asks `grippo::format::msgpack_looks_like(payload)` (`grippo.format.msgpack_looks_like` in Python, and `Msgpack::looks_like` calls it): a map or array marker byte (0x80 to 0x9f, 0xdc to 0xdf) on bytes that aren't UTF-8. It needs the `parse` feature and not `format-msgpack`, so it adds no `rmp` or `rmpv` to a build.
- `protobuf` reads the descriptor set `protoc --descriptor_set_out` writes, in base64 as `descriptors` in settings, with the full name of the message as `message`. An enum writes its value's name, a map field `<field>.<key>` in key order, and bytes their raw bytes. A field left at its default writes nothing. In a field of JSON text an `int64` or `uint64` is a string, as protobuf's JSON mapping writes one.

## HTTP messages

`http` writes a request's `method`, `path` and `version`, a response's `version`, `status` and `reason`, and each header as `headers.<name>` with the name in lower case.

- The body is `Parsed::Body`, bounded by `Content-Length`, with its `format` from `Content-Type`: `ndjson` for JSON, `xml`, `csv`, `yaml`, `toml`, `msgpack` or `protobuf`.
- A length past the input is `Malformed`, except on a `1xx`, `204` or `304` response, which has no body.
- A response to `HEAD`, or a capture cut short, reads under `incomplete_body`, which hands on what is there.
- A chunked body writes `chunked` = `true` and the parser returns `Done`, because chunks aren't one span.
- More than 128 headers is `Limit`.
- `headers` reads a block closed by a blank line or the end of the input, and enforces no `Content-Length`. Bytes after the blank line go on as the body. A folded header line is `Malformed`.

## OTLP protobuf

OTLP is the OpenTelemetry protocol for sending logs, metrics and traces, and grippo reads its logs. `otlp_protobuf` framing is the protobuf twin of [`otlp_json`](parse.md#framing). With `format-otlp`, `Protobuf::otlp(message)` reads an OTLP logs message, a `LogRecord`, `Resource` or `InstrumentationScope`, by the schema built in. The schema is the opentelemetry-proto common, resource and logs files, compiled by protox into a set checked into the crate.

- It writes OTLP/JSON's names and values, so a record reads as `ndjson` reads its JSON form.
- `traceId`, `spanId` and `parentSpanId` are in lower-case hex, every other bytes value such as `bytesValue` is in base64, `body.stringValue` is text, and `severityNumber` is its number.
- Every value is copied, the body too, because prost-reflect decodes into owned values.
- A protobuf field has no presence, so a zero one writes nothing.

See [the parse driver](parse.md) for chains, framing and settings.
