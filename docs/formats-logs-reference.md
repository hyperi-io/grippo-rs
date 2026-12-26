# Log formats: reference

Syslog, CEF, LEEF, CRI, GELF, HEC, Beats, cloud and W3C logs, as grippo's [stock parsers](formats.md#the-parsers) read them.

## Syslog

`syslog` reads these forms:

- RFC 5424, with structured data as `structured_data.<id>.<param>`, and an element with no params as `structured_data.<id>`, empty. An id is written with each of its params. Structured data stays in the message when the ids written would pass both 1 MiB and 16 times the line's length.
- BSD RFC 3164.
- Cisco's origin id before the header, as the `hostname`, when `cisco` is on.
- The shorter header some senders write after the version.

`auto` takes syslog on a `<PRI>` at the start, or on a file's header whole: `Mmm dd hh:mm:ss host tag:`. The message goes on as a body. `syslog_nopri` reads the same, and any line with no `<PRI>` that starts with a timestamp the BSD reader knows and has a space, or `:` and a space, after it.

The BSD reader reads a hostname only after a timestamp. `<14>Application started successfully` has none: the first word is the message's, as Python's `SysLogHandler` sends a line. A word holding a quote, a brace, a bracket or a comma isn't one either, so JSON straight after the timestamp is the message whole. A zone name and a `:` after the timestamp is the `timezone` field, as `UTC` is in `Mar  1 00:04:11.123 UTC: %SYS-5-CONFIG_I: ...`, which Cisco IOS writes under `show-timezone`. A tag after it is the app name. With no `:` the word is the hostname. The names read are `UTC`, `GMT` and the common zone abbreviations.

`facility` and `severity` are codes, `20` and `5`. `Syslog::new().levels(Levels::Names)`, or `levels: names` in its settings, writes the names receivers write instead, `local4` and `notice`, from `syslog::FACILITIES` and `syslog::SEVERITIES`.

- `facility_name`, `severity_name`, `facility_code` and `severity_code` map them both ways.
- `severity_word` gives the long form GELF receivers use, `informational` for 6.
- `split_pri(pri)` gives a PRI's `(facility, severity)` and `join_pri(facility, severity)` goes back, both as `facility * 8 + severity`.
- A PRI over 191, a facility over 23 or a severity over 7 is a `PriError`, never masked into range.

Detecting a file's header or a line with a `<PRI>`, which checks its hostname, adds little to a line ([the detection figures](benchmarks.md#detecting-a-format)).

## Syslog without a PRI

A file or a relay often holds syslog with its `<PRI>` gone. `syslog` takes such a line only as rsyslog writes it to a file: a month-name timestamp with seconds, a hostname, then a tag ending in `:` or a nested format. The tag holds no space and no `=`. `auto` detects that form, although an application line can take it: `Jan 15 09:00:01 ERROR main: lost` reads with `ERROR` as the host. A chain's body detection finds syslog only by its `<PRI>`, so a body holding such a line needs `syslog` named after the hop that hands it on.

`syslog_nopri`, which you name, takes the other lines that start with a timestamp: an ISO 8601 one, one before a device's `host key=value`, or one before a `:` with no host. An application's own log line starts the same way, so `auto` never picks it. Write `syslog_nopri > auto` for a source you know is syslog. Neither parser invents a `pri`, `facility` or `severity` the line didn't have.

## Cisco headers

Cisco headers carry more, and `syslog` reads them only when asked, with `cisco: true` in its settings or `Syslog::new().cisco(true)`. The check for Cisco evidence costs every line that opens like one of these headers, which is too much for a reader that is on for everything. Without it a Cisco line reads as plain RFC 3164, which still reads IOS's opening sequence number, `81: `, as `sequence`. With it:

- A relay's counter before that number makes two, `24: 000024: `, written as `counter` and `sequence`, and the second has three digits or more.
- A time of day with no date after them, `02:18:37`, is the `timestamp`, and the record has no date field.
- IOS XR names the node and the router before the timestamp and the task after it. In `<189>RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[65710]: %SYS-5-CONFIG_I : ...` the `node` is `RP/0/0/CPU0`, the `hostname` `router`, the `appname` `config` and the `procid` `65710`.
- A relay's counter may lead a router and its task with no timestamp, `326: ROUTER-TEST TELNETD_[65778]: `, and before an XR node it is the `counter`.
- With only a time of day, a number or a node id before its text, a line with no `<PRI>` is no match. After a `<PRI>` the number is still the `sequence`, and the other two stay in the message.

A Cisco `%LINK-5-CHANGED:` code or a whole Huawei `%%01MOD/4/BRIEF(l):` code is never the hostname or the `appname`, with `cisco` on or off, because RFC 3164 4.1.3 has a TAG alphanumeric: it opens the message. Any other word that starts with `%` or `%%`, `%worker:` or `%%weird:`, is a tag like any other.

The origin id, the second counter, the time of day, the XR node and a router with its task are read only with Cisco evidence. Evidence is a `*` or `.` clock marker before the timestamp, or a `%FACILITY-SEVERITY-MNEMONIC:` code, with a severity from 0 to 7, opening the message. Without it the header is plain RFC 3164, so `<34>su: Nov 14 08:30:56 login failed` is the tag `su` and a message.

## CEF, LEEF and CRI

Each of the three has its own escapes and header:

- CEF reads the header and its `key=value` extension, escapes undone. In an extension value `\\`, `\=`, `\n` and `\r` are the spec's escapes. So a Windows path or `DOMAIN\user` sent with one backslash reads its `\n` and `\r` as line ends, and the sender writes `\\`. One space separates two pairs, and any before it are the value's, as the spec has it: `msg=x  act=y` gives `msg` a space at its end.
- LEEF 1.0 is tab-separated. LEEF 2.0 uses the separator its header gives: one character, a lone `\` included, or its code point as `xH` to `xHHHH` or `0xH` to `0xHHHH`. A 2.0 header whose sixth field holds `=` has left the separator out, and a tab separates the attributes. With `ESC` as the separator, the attributes are read as written, colour codes and all.
- CRI is a container runtime log line. `auto` takes it on ` stdout F `, ` stdout P `, ` stderr F ` or ` stderr P ` in the first 64 bytes, with `:` allowed after the flag, as in `F:tag`. It writes `partial` as `true` for `P` and `false` for `F`, and `tags` as what follows the flag's `:`. The message goes on as a body. The time is read by where its digits and marks sit, not checked against a calendar.

A CEF or LEEF line with terminal colour codes, as `grep --color` or a log viewer writes them, reads as the line without them, and `auto` and `syslog` take it on a marker that follows some. Syslog reads a header that follows some too.

A CEF or LEEF line is no match when its header doesn't end in the first 16 KiB, colour codes aside, or takes more than 16 KiB of codes.

## GELF, HEC and Beats

GELF 1.1 makes `version`, `host` and `short_message` mandatory.

- `host` must be a string with something in it, however its key is spelled. `auto` goes on to the next candidate for a message without one, and `allow_missing_host: true` takes a message with no usable `host`.
- A message with two `host` keys is judged on the first, which is the one a lookup finds.
- Additional fields are written without their leading `_`, except one named for a GELF field: `_host` stays beside `host`.
- It reads as `ndjson` reads a record, 64 levels deep.
- `auto` finds a message by the literal keys, so one that spells `version` or `short_message` with a JSON escape needs `gelf` named in the chain.

A Splunk HEC event has `event` and at least one more key, every key one of `time`, `host`, `source`, `sourcetype`, `index`, `fields` and `event`. `auto` takes it only where a plan's `candidates` lists `hec`.

- `auto` leaves any other object to the next candidate, `ndjson` among them. A plain log whose keys are a subset of those with `event` and one more is read as HEC, so a transport that knows its input names the parser.
- An object `event` has its keys at the root with no `event.` in front. A string or number `event` is `message` and goes on as the body, so a syslog or CEF line inside it is read next. Any other kind of `event` is written under `event` as `ndjson` writes it.
- `host`, `source`, `sourcetype`, `index` and `time` are written at the root, `time` under HEC's own name. `fields` is flattened to the root with no `fields.` in front. An app that wants `timestamp` for `time` renames it.
- Fields come out in key order, except on the second read below. A name is written once: a key of the event wins over the envelope's, and between the envelope's own keys the first in the record wins. A name `fields` repeats is a list, as `ndjson` writes one, and an `event` written under `event` keeps that name from `fields`.
- It reads as `ndjson` reads a record, 64 levels deep, in one pass. A record whose names one pass can't settle, such as `fields` beside an event that is an object, is read again with the event first.
- `auto` finds an event whose `event` key is spelt with a JSON escape too.
- A transport that knows its input is HEC sets `lenient: true` ([`hec::HecConfig`](parse-reference.md#format-settings)). Any object with an `event` is then HEC, `event` alone is enough, and a key outside the envelope, such as `channel`, is read past and writes nothing. `auto` never takes a lenient parser.

An Elastic Beats event has an `@metadata` object that holds a `beat` key. `auto` takes it only where `candidates` lists `beats`.

- `auto` goes on to the next candidate for an object whose `@metadata` has none.
- It is written as `ndjson` writes it, names unchanged and `@metadata` kept, and a string `message` goes on as the body. A second one is a field like any other.
- `auto` finds an event whose `@metadata` key is spelt with a JSON escape too.

## Cloud logs

`format::cloud::CloudLog` names the space-separated fields of AWS's log lines by position. A value is quoted or bracketed where AWS writes it so, and is written without them. `-` is written as it is. A quoted value ends at a `"` followed by a space or the line's end. S3 writes a client's own quotes as they came, so an `aws_s3` value ends at the quote the next field can follow, and a line whose request or user agent could be read two ways is `Malformed`.

| Parser | Constructor | Reads | Required through |
| --- | --- | --- | --- |
| `aws_alb` | `CloudLog::aws_alb()` | Application Load Balancer access log | `ssl_protocol` |
| `aws_nlb` | `CloudLog::aws_nlb()` | Network Load Balancer TLS access log | `tls_protocol_version` |
| `aws_elb` | `CloudLog::aws_elb()` | Classic Load Balancer access log | every field |
| `aws_s3` | `CloudLog::aws_s3()` | S3 server access log | `version_id` |
| `aws_vpc_flow` | `CloudLog::aws_vpc_flow()` | VPC flow log, the default fields | every field |

For a custom VPC flow format, `CloudLog::aws_vpc_flow_format(format)` takes the `${field}` names, writes `-` as `_` and wants every field it names.

In config the name picks the layout, and `aws_vpc_flow`'s settings take the custom format as `format`, as `CloudLog::from_config(name, &CloudLogConfig)` does.

AWS adds fields at the end of these lines and says to ignore what you don't expect. So fields past the last name are dropped, and a line that reaches its Required through field writes what it has. A shorter one is `Malformed`. A dissect pattern can't do that, because it has to consume the whole line. AWS's own ALB log examples hold fewer fields than the layout documents. CloudFront's standard logs are W3C extended logs, which `format::w3c` reads.

## W3C extended logs

With `format-w3c`, `format::w3c::W3c` reads a web or proxy server's extended log one line at a time.

- A `#Fields:` line names the columns, and any other `#` line is a directive that writes nothing.
- A record's values split on ASCII whitespace, with `-` written as an empty field.
- A value in `"` may hold whitespace, `""` in it is a quote, and a quote that never closes is an ordinary byte.
- IIS and the Windows HTTP Server API never quote a value. After a `#Software:` line naming `Microsoft Internet Information Services` or `Microsoft HTTP Server API`, a quote is a byte the client sent and stays in the value, until a header block without such a line.
- With names from `W3cConfig` or `with_names` and no header read, a value is read as the W3C draft writes it, its quotes dropped.
- A record with no names yet is `W3cError::NoFields`, and one with a different count of values is `W3cError::Columns`, with nothing written.

The names belong to one file, so keep a reader per file. `names()` and `W3c::with_names` save and restore them for a reader that picks the file up again, but don't say IIS wrote it. So give a new reader of an IIS file its `#Software:` and `#Fields:` lines instead. `W3c::from_config` takes the names from a `W3cConfig`'s `names`. A reader holds that state from line to line, so it is no parser and no chain names it.
