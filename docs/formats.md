# Stock formats

The parsers grippo ships, each a [`Parser`](parse.md#a-parser) to name in a chain. It is the Formats box drawn in [the architecture diagram](architecture.md).

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::format` | one `format-*` feature a format | `crates/grippo/src/sub/formats/format/` | `Formats` |

## Each format in detail

The parsers' rules are on three reference pages, and their config keys are in [the settings table](parse-reference.md#format-settings):

| Page | Formats |
| --- | --- |
| [Log formats](formats-logs-reference.md) | Syslog, CEF, LEEF, CRI, GELF, HEC, Beats, cloud logs, W3C |
| [Text and fields](formats-text-reference.md) | Dissect, key=value, logfmt, query strings, Prometheus, CSV |
| [JSON, XML, binary](formats-data-reference.md) | Numbers, JSON, XML, config files, HTTP, binary formats |

## The parsers

Each stock parser sits behind a feature. `format::Formats::stock()` holds `syslog`, `syslog_nopri`, `cef`, `leef`, `ndjson`, `gelf`, `hec`, `beats`, `cri`, `xml`, `kv`, `uri` and `query` where a build has them, with [the decoders](parse.md#decoding-layers).

`auto` chooses among the parsers the tables below mark with a detection rule. `hec` and `beats` have one, but `auto` takes them only where a plan's `candidates` lists them, because their signatures read the whole of each JSON record, which a plan that wants neither shouldn't pay for.

### Log and event formats

Each row gives the feature, what `auto` detects it on, and what it reads.

| Name | Feature | Detected on | What it reads |
| --- | --- | --- | --- |
| [`syslog`](formats-logs-reference.md#syslog) | `format-syslog` | `<PRI>` at the start, or a file's header | RFC 5424 and BSD RFC 3164 |
| `syslog_nopri` | `format-syslog` | never | The same, for a line with no `<PRI>` |
| `cef` | `format-cef` | `CEF:` and seven pipes | The header and its `key=value` extension, escapes undone |
| [`leef`](formats-logs-reference.md#cef-leef-and-cri) | `format-leef` | `LEEF:` and five pipes | LEEF 1.0 and 2.0 |
| `cri` | `format-cri` | ` stdout F ` or a sibling, in the first 64 bytes | A container runtime log line |
| [`ndjson`](formats-data-reference.md#json-records) | `format-ndjson` | `{` at the start | One JSON object a record |
| [`gelf`](formats-logs-reference.md#gelf-hec-and-beats) | `format-gelf` | `{`, `"version"` and `"short_message"` | GELF 1.1 |
| `hec` | `format-hec` | `{` and `"event"`, where `candidates` lists `hec` | A Splunk HEC event |
| `beats` | `format-beats` | `{` and `"@metadata"`, where `candidates` lists `beats` | An Elastic Beats event |

### Text and field formats

These are named in a chain, except `xml` and `dissect`, which `auto` can find.

| Name | Feature | Detected on | What it reads |
| --- | --- | --- | --- |
| [`xml`](formats-data-reference.md#xml-documents) | `format-xml` | `<` and a name, `?` or `!` | One XML document |
| [`kv`](formats-text-reference.md#keyvalue-lines) | `format-kv` | never | `key=value` pairs |
| [`logfmt`](formats-text-reference.md#logfmt) | `format-kv` | never | `kv` under the line reading |
| [`csv`](formats-text-reference.md#csv-options) | `format-csv` | never | One RFC 4180 record an input |
| [`dissect`](formats-text-reference.md#dissect) | `format-dissect` | the literal its pattern starts with, when it has one | Fields between fixed delimiters |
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
| [`otlp`](formats-data-reference.md#otlp-protobuf) | `format-otlp` | never | One OTLP logs message an input |
| `ini`, `properties`, `dotenv` | `format-ini` | never | One config file an input: INI, Java `.properties` or `.env` |
| `yaml` | `format-yaml` | never | One YAML document an input |
| `toml` | `format-toml` | never | One TOML document an input |
| `http`, `headers` | `format-http` | never | An HTTP/1.x request or response, or an RFC 822 header block |
| `msgpack` | `format-msgpack` | never | One MessagePack map or array an input |
| `protobuf` | `format-protobuf` | never | One protobuf message an input |

The `yaml`, `toml`, `msgpack` and `protobuf` parsers name fields as `ndjson` names them, and `protobuf` reads its message by a descriptor set from config.

`Formats::stock()` also builds `grok`, `csv`, `dissect`, the cloud log parsers, `ini`, `properties`, `dotenv`, `http`, `headers`, `protobuf` and `otlp` from their settings ([the settings table](parse-reference.md#format-settings)). The access log parsers, `logfmt`, `prometheus`, `yaml`, `toml` and `msgpack` are built and registered by the caller.

`syslog` and `ndjson` are [Generic](parse.md#detection), so a Specific parser that fires on the same line wins: a GELF message under syslog parses as `gelf`.

`kv` is never picked by `auto`. Pairs of `name=value` have no marker that prose, a URL's query string and a shell command don't share, so a rule of thumb would parse lines that only look like pairs. Name it where a source sends them: `syslog > (cef, kv)` tries CEF on the message and then key=value.

See [the parse driver](parse.md) for chains, framing and settings.
