# Parse driver reference

The rules a parser keeps, and the settings, bounds and counters of a plan. To run a chain, start with [the parse driver](parse.md).

## The contract

A parser keeps these promises to the driver:

- `NoMatch` wrote nothing.
- A span the parser accepts is never one its signature rules out, unless the parser sets `gated_by_signature` to `false`, as `gelf` does for escaped keys.
- A `Body` span lies inside the input. A `Decoded` body is bytes the parser owns.
- Every prefix pushed is popped before returning, on an error too.
- The work is at most proportional to the input, or for a decoder to its output, which its cap bounds.

So decide before you write, or return an error and the driver rolls your fields back.

## The field sink

The caller writes the `FieldSink`, so an application puts fields straight into its record type. A name written twice is a list. A value is a span of the input, or a copy when the parser had to unescape it, with a `Hint` (`Text`, `Int`, `Float`, `Bool`, `Ip`, `Timestamp`, `Json`). The sink decides what to store, or `Fields` stores it.

Write values as borrowed spans (`FieldValue::borrowed`). Copy only when you had to rewrite the bytes.

`Fields` keeps:

- names back to back in one buffer
- a value as a span of the input, a borrow or a copy in one arena
- buffers that `FieldBuffers::open` and `Fields::close` move from record to record

`Fields::value_at` reads any value as a borrow of the `Fields`. `Fields::lent_at` says whether the parser lent it rather than making it, which stays true after `Fields::into_owned` copies it. `Fields::write_to` passes native numbers to `number`, passes values still stored as borrows to `field`, and sends other values to `field_copy`. `PrefixStack` does the prefix bookkeeping for a sink of yours, names as [Field names](#field-names) gives them included. `value.number()` reads a number's text as a typed value ([how numbers read](formats-data-reference.md#numbers)).

A parser that writes its body as a field too, as syslog writes `message`, calls `out.body_field(...)` for it. A sink gets it as any other field. `auto*` reads the body and skips the copy.

What a parser calls depends on the value:

- A number it holds as a number: `out.number(name, number)`.
- A value whose bytes live for the call alone: `out.field_copy(name, bytes, hint)`.
- A value it unescapes or rewrites: `out.field_with(name, hint, len_hint, fill)`, where `fill` appends the bytes to the buffer it is given. `Fields` lends its arena, so the value is written once and no `Vec` is made.

All three have default bodies, so a sink that overrides none gets the field it always got. That is the number's text, a whole number as `to_string` writes it and a float as `{:?}`, under `Hint::Int` or `Hint::Float`, and an owned value for the other two.

- A sink that sits between a parser and the caller forwards `number` and `field_copy`, and `field_with` unless it reads the bytes before it forwards them.
- The driver keeps the text for a next hop that reads the value, and still forwards the number as a number, including when it hands the value on.
- `yaml`, `msgpack`, `toml` for integers in another base, `protobuf` and the `http` status write numbers. A float that isn't finite is text.

## Field names

A name is its keys joined with `.`, in `grippo::path::Path`'s grammar. An empty key, or one holding `.`, `[`, `]` or `"`, is written as a JSON string in brackets, with no `.` before it, so `{"a.b":1}` writes `["a.b"]` and `{"a":{"b":1}}` writes `a.b`. Every other key is written as it is.

Every stock parser whose keys come from the record quotes them, syslog's structured data names included. Grok reads `[a][b]` references and named groups the same way, so `[a][b]` is `a.b` and `[a.b][c]` is `["a.b"].c`. A sink that joins prefixes itself drops the `.` before a part that opens with `["`, as `PrefixStack` does.

The readers take the same names: `record::Fields`, a hop's `field("...")`, scrub's `except_fields`, and `xml`'s `single` and `carry`. `field("a[\"b\"]")` and `field("a.b")` name the same field. `grippo::path::keys` gives a name's keys decoded, for a flat writer: `["say \"hi\""]` is the one key `say "hi"`, `["a.b"]` is `a.b`, and `a.b` is `a` then `b`.

## Errors

Every grippo error implements `Classify`, but for `grippo::regex::Error` and `grippo::grok_crate::Error`, which copy another crate's. `error.class()` gives its `ErrorClass` with no match on the crate's own variants: `malformed`, `missing`, `limit`, `type`, `range`, `refused`, `state` or `external`, the same words in every crate. A third-party error sits behind `source()`, boxed, so a dependency's next major isn't a change to grippo's types. `ResolveError::Settings`, `ProtobufError::Descriptor`, `GrokError::Json` and `regex::Error` keep only its text.

A parser of yours returns `ParseError::Malformed`, `ParseError::Incomplete` for a record whose input ends before it closes, or `ParseError::Limit` where they fit, and `ParseError::Other { class, source }` for any other failure.

The `ndjson` and `gelf` parsers give one answer for a record that fails, the first that holds:

| Order | The record | `ndjson` | `gelf` |
| --- | --- | --- | --- |
| 1 | The walk passes the nesting bound or the name budget | `Limit` | `Limit` |
| 2 | A container past the bound, read by brackets and quotes | `Limit` | `Limit` |
| 3 | A root object past `{"` that never closes | `Incomplete` | no match |
| 4 | Anything else the walk rejects | `Malformed` at the byte it stopped | no match |

`plan.frame` and `plan.finish` return a `framing::FrameError`. `Malformed` and `Truncated` have class `malformed`. `TooLong` (a record over `max_bytes`), `TooMany` and `TooManyGroups` (a document past [`framing_max_records` or `framing_max_groups`](framing.md#caps)) have class `limit`. `ParseError::Frame` holds one, and `?` converts it.

## Detection cost

A transport that knows its format avoids detection by naming the parser:

- Detection costs little over a named chain on a hit, and little on a line none takes ([the detection figures](benchmarks.md#detecting-a-format)).
- NDJSON pays most. Every JSON line opens with `{`, so it passes GELF's anchor, and GELF's `"short_message"` is then searched for across the whole line.
- A `candidates` list without `gelf` skips that scan, but then GELF is never detected and a JSON line goes to the next candidate that takes it. That suits a stream known to carry plain JSON.

## How a chain parses

- A record parses the same way every time, whatever came before it.
- `auto*` ends its chain. It skips the field a parser writes as a copy of its body, so a body isn't parsed twice.
- The first hop writes plain names. Every other parser writes under its name and a dot (`cef.act`), and `prefix` sets either.
- A value its parser had to unescape is parsed where it sits, and the fields below it are copied out once.
- A named parser's signature runs first unless the cost table says the parser rejects a line more cheaply. A parser whose `gated_by_signature` is `false`, as `gelf`, `hec` and `beats` are, skips it. The table is the `x86_64` one, so off `x86_64` every other signature runs first.

## Bounds

A record's work is bounded three ways:

- `max_depth` (4) is the most parsers on one branch, from 1 to 64. A longer chain doesn't compile. `auto*` that gets there with something still detectable ends `DepthLimit`.
- `max_invocations` (256) is the most parser calls a record takes, from 1 to 65,536. A parser that takes nothing gives its call back, and its input stays charged to the byte budget.
- A byte budget of 8 x `max_depth` x the record's length, at least 64 KiB. Every `auto` signature scan, parser call and copy the driver makes is charged its input's length, and every value kept for the next hop 8 bytes. A parser its signature gate skips is charged its input's length and isn't a call. A chain that scans and parses each level once never reaches it.

Past the invocation limit or the budget, the record ends `Truncated` and keeps what parsed before.

Body detection has its own limit and budget of the same size, so a record does at most twice the configured work. Bytes a decoder writes add to both budgets, except inside a detection, where they add to the detection's alone. A detection past either drops its fields and layers. Parser counters keep its calls.

That holds the driver's work proportional to the record, for parsers and signature checks that keep their own work proportional to their input. It can't bound a parser of yours that doesn't.

## Formats

`format::Formats::stock()` holds the stock parsers a build has, so a chain builds most formats from config with no constructor of yours. Which ones `stock()` builds from settings, which a caller registers, and what `auto` picks each on, are in [the parser list](formats.md#the-parsers).

- A name is `format` or `format:instance`. The format picks the parser, and the whole name prefixes its fields and labels its counters, so `kv:fw` and `kv:vpn` count apart.
- An instance is lower case letters, digits, `_` and `-`, with no dot, because the name prefixes field paths. A registry and a config reject `grok:fw.prod` with an error that names it.
- With settings, a name is built by the factory its format holds when the plan compiles. A stock instance such as `charset:windows-1252` is a ready parser only when it has no settings.

Settings decide what builds:

- `grok`, `dissect`, `protobuf` and `otlp` can't build without settings, and nor can a bare `charset`, which has no code page. The compile says so.
- `formats()` lists every format name held, sorted, those that build only from settings included.
- `register(parser)` adds a parser under its name, and `register_factory(format, factory)` builds a format from settings. Either replaces a stock one of the same name, except that a parser `auto` can't detect never replaces one it does: that's `ResolveError::Undetectable`.

## Format settings

Each format's settings are a serde type in its module of `grippo::format`, `grippo::grok` or `grippo::decode`, with `from_config` or a constructor that takes it. Every one has `Default`, rejects a key it doesn't know, and derives a JSON Schema under `schemars`.

| Format names | Settings | Keys |
| --- | --- | --- |
| `syslog`, `syslog_nopri` | `syslog::SyslogConfig` | `levels`, `cisco` |
| `ndjson` | `ndjson::NdjsonConfig` | `arrays`, `objects`, `nulls` |
| `kv` | `kv::KvConfig` | [key=value](formats-text-reference.md#keyvalue-lines) |
| `csv` | `csv::CsvConfig` | [the CSV options](formats-text-reference.md#csv-options) |
| `dissect` | `dissect::DissectConfig` | `pattern`, `append_separator`, `trim_line_end` |
| `xml` | `xml::XmlParserConfig` | [`keyed`](formats-data-reference.md#xml-documents) |
| `grok` | `grok::GrokConfig` | `patterns`, `library`, `dialect` and the keys below |
| `gelf` | `gelf::GelfConfig` | `allow_missing_host` |
| `hec` | `hec::HecConfig` | `lenient` |
| `ini`, `properties`, `dotenv` | `ini::IniConfig` | - |
| `http`, `headers` | `http::HttpConfig` | `incomplete_body` |
| `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3`, `aws_vpc_flow` | `cloud::CloudLogConfig` | `format` |
| `protobuf`, `otlp` | `protobuf::ProtobufConfig` | `message`, `descriptors` |
| every decoder | `decode::DecoderConfig` | `max_bytes` and the keys below |

- `syslog` takes `levels`, as `numbers` (the default) or `names`. `cisco` reads [Cisco's header forms](formats-logs-reference.md#cisco-headers) and is off by default. A `%FAC-SEV-MNEMONIC` code isn't a tag, as RFC 3164 4.1.3 has a TAG alphanumeric, so it stays in the message. The name `syslog_nopri` sets `pri_optional`.
- `ndjson` takes `arrays` as `each`, `json` or `json_compact`, `objects` as `flatten`, `json` or `json_compact`, and `nulls` as `skip` or `keep`.
- `dissect` needs `pattern`. `trim_line_end` is true by default, and false matches the input as given.
- `grok` needs `patterns` and also takes `strict`, `validate`, `span` and `drop_empty`.
- `ini`, `properties` and `dotenv` take no keys, because the name picks the syntax. `http` and `headers` take `incomplete_body`, which hands on a body shorter than its `Content-Length`. The name picks what it reads.
- `aws_vpc_flow` alone takes `format`, the flow log's `${field}` format string.
- `protobuf` and `otlp` need `message`. `descriptors` is for `protobuf` alone, the `FileDescriptorSet` in base64.
- `skip_whitespace` is for `base64` and `base64url`. `charset` is for `charset`, its label, else the instance's, so `charset:latin1` reads Windows-1252. `prefix` and `escaped` are for `rsyslog`.

The name picks the variant where one type covers several. A key for another variant is rejected when it is set: `pri_optional: true` on `syslog`, or `descriptors` on `otlp`. `headers` accepts `incomplete_body` and ignores it. `logfmt` is `kv` with a preset. Register `Kv::logfmt()` and name it, or set `kv` to `KvConfig::logfmt()`. A format outside the table takes none.

`gelf::GelfConfig` has `allow_missing_host`, which reads a message whose `host` is missing, empty or not a string. `hec::HecConfig` has `lenient`, which takes any object with an `event` as HEC and reads past a key outside the envelope. `w3c::W3cConfig` sets the names a `w3c::W3c` reader starts from. That reader keeps a file's `#Fields:` line between records, so it is no parser and no format builds it.

## Framing details

- `none` takes `trim_cr: true`, which drops the `\r`s that end a record, for a reader that splits at `\n` and leaves them, so `a=1\r` is `a=1`. Off, a parser sees the `\r`, and GREEDYDATA and a regex `.` keep it.
- `multi_line` joins a line to the record before it when the line starts with a continuation prefix (a space, a tab or `Caused by:` by default, even when the line matches `start`), or when it doesn't match the `start` regex.
  - `continuation: []` turns the prefixes off, so only `start` decides.
  - It stops at `max_lines` (500) or `max_bytes` (1 MiB). A line longer than `max_bytes` is a record alone.
- `otlp_json` gives each record its `resource` and `scope` as the frame's `context`, and their `schemaUrl`s as `resource_schema_url` and `scope_schema_url`, plain text. The spec's ids are case-insensitive hex, so a record's `traceId` and `spanId` are written lower case, as `otlp_protobuf` writes them.
- `auto` frames an input whose first key is `resourceLogs` as `otlp_json`. Any other input is one record, so one transport can take [OTLP](formats-data-reference.md#otlp-protobuf)/JSON exports beside single records for `auto` to parse.
  - Each record keeps OTLP's own field names. An app that stores another schema maps it.
  - An export with another key before `resourceLogs` is one record.
- `otlp_protobuf` makes each log record a record of its own protobuf bytes, as the sender wrote them, with its `resource` and `scope` as protobuf context and the same two schema URLs.
  - Each record is borrowed from the export. The resource, scope and schema URLs are copied once, and the frames under them share the copy.
  - `Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord")` reads one into the fields `ndjson` writes for its OTLP/JSON form.
  - The [tokio stream](framing.md#tokio) splits no OTLP export. Read one whole, and its frames borrow from that buffer.
- `w3c` reads a `#Fields:` line as the column names, and each data line becomes a JSON object for `ndjson` to parse, its keys in column order. It reads a line as `format::w3c` does: a value in `"` is whole, `-` is empty and a quote in an IIS file stays. A line with another count of values than names, or one before a `#Fields:` line, is `FrameError::Malformed`.

## Framing timeouts

A joined record waits `timeout_ms` (1,000) for its next line. The next input or `plan.flush(&mut state, now, &mut out)` releases one that has waited that long, so call `flush` on a timer. Call `plan.finish(&mut state, &mut out)` at the end of the stream.

- `finish` returns a `FrameError` when the end of a stream raises one, such as a last record over `max_bytes`. The records released before it stay in `out`.
- After `finish`, failed or not, the same `FrameState` starts a new stream.
- A line that arrives after the timeout starts a record of its own, whether or not the timer ran first.
- Pass times that never go back.
- `max_lines`, `max_bytes` and `timeout_ms` are each at least 1. A `start` regex that doesn't build, or a bound of 0, fails `FramingPlan::new` with a `FramingConfigError`, and the plan's compile with `PlanError::Framing` holding it.

CSV fed in chunks, with its header row read from the stream, goes through [`format::csv::CsvReader`](formats-text-reference.md#csv-streams). A parser is shared by every source, so it can't hold the names a stream's first record gave.

## Config

A plan loads from a config like this:

```yaml
chain: syslog > auto        # required: a string, or a list of hops
fallback: raw               # raw, reject, or a parser name
max_depth: 4
max_invocations: 256
framing: { kind: none }
settings:                   # per parser, keyed by its exact name
  "grok:fw": { patterns: ["^FW %{WORD:action}$"] }
```

`candidates: [cef, leef]` limits what `auto` detects to those two. The list form takes a setting a hop:

```yaml
chain:
  - syslog
  - { format: [cef, leef], prefix: "event." }
  - { field: msg, format: "grok:fw", fallback: reject,
      settings: { "grok:fw": { patterns: ["^FW %{WORD:action}$"] } } }
```

- Only `chain` is required. An empty chain doesn't compile.
- A hop is a string in the chain's grammar, or a table with `format` and any of `field`, `fields`, `each`, `prefix`, `fallback` and `settings`.
- `detect_bodies` (true) detects the body the chain's last parser hands on, a parser `auto` picked included. `false` leaves a bare `syslog` to parse its header alone.

A hop and its settings follow these rules:

- A hop's `settings` entry replaces the plan's for that parser. It applies to the parsers the hop names, its format list and its fallback. An `auto` or `auto*` hop names only its fallback, so any other key there is stray. A detected parser's settings go under the plan's `settings`.
- Unknown keys are rejected. So are settings for a parser the chain never runs, and a `fallback` on an `each` hop or one with a list or glob of fields. The plan's `fallback` doesn't run on such a hop either.

What `auto` detects follows these rules:

- Without `candidates`, `auto` detects each detectable parser given `settings`, the plan's or a hop's, then every other detectable parser the registry holds, so a configured parser wins a tie with the stock one of its name. A name in `candidates` that `auto` can't detect fails the compile.
- `hec` and `beats` join only where `candidates` lists them, whatever `settings` or a hop gives them. Under `chain: auto` with no list, settings for `hec` are stray.
- A registry that gives one parser object under two names gives `auto` one candidate. It carries the name the config built it under, so a resolver mapping `arcsight` to the stock `cef` object, with settings for `arcsight`, has `auto` report `arcsight` for a CEF line. With settings for both names, the first in name order is the one tried. Registering a parser under a name already held keeps that name's place in `auto`'s order.
- An instance such as `gzip:small` is a candidate beside the stock `gzip`, so a record over its cap can still read through the stock one. Name `candidates` to hold `auto` to the instance's limits.
- `auto`, `each`, `field`, `raw` and `reject` are the chain's words, so no parser's format is named one.

The types are plain serde, and `schemars` adds JSON Schema.

## Counters

With the `metrics` feature the plan registers its counters at compile, so a record pays no label lookup. Every name starts `grippo_`, and the config's `name` (default `default`) is the `plan` label, so plans with different names count apart. Each name is a series per counter, so take it from a small, stable set. The first 64 distinct names a process uses keep a label, and every later one counts under `other`.

| Counter | Counts |
| --- | --- |
| `grippo_parse_layer_total{plan,depth,format}` | A parser that took an input |
| `grippo_parse_detected_total{plan,format}` | An input this parser won by detection |
| `grippo_parse_fallback_total{plan}` | A record that ended `Fallback` or `Rejected` |
| `grippo_parse_truncated_total{plan}` | A record that ended `Truncated` |
| `grippo_parse_error_total{plan,format}` | A parser error |
| `grippo_parse_detection_dropped_total{plan}` | A body detection dropped for passing its limit or budget |

`depth` is 0 at the record. Each parse adds to them as it goes. Threads that share a plan add to the same counters, which slows each parse once two or more threads share it ([the async figures](async.md)). `plan.batch()` gives a scope that parses the same way and adds once, when it's dropped or on `publish()`, so the counters are late by the length of the batch and no more. Grok keeps its tier counts with the batch.
