# Feature flags

The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`. No feature needs a network or TLS, and only `tokio` pulls in an async runtime. `Cargo.toml` is the source for these tables.

Each table gives a feature, whether it is on by default, what it pulls in and what it gives you. A feature with its own page links to it.

## Core

### Matching and parsing

These are the engines and the parse driver, with two opt-in checks for tests and corpus gates.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`strmatch`](strmatch.md) | yes | thiserror, regex-syntax, regex-automata, aho-corasick, memchr | Regexes run on the cheapest engine that gives the same answer, and signature sets |
| [`parse`](parse.md) | yes | strmatch, ahash, hashbrown, serde, serde_json | The `Parser` trait, the chain driver, framing and the config types |
| [`field`](field.md) | no | memchr, regex-syntax | `field::FIELDS`, the field scanners exact to their grok regex, and `field::Edge`, the lookarounds they check |
| `schemars` | no | parse, schemars | JSON Schema for the parse config types |
| [`backtracking`](strmatch.md#tiers) | no | strmatch, fancy-regex | Lookaround and backreferences on fancy-regex, through `StrMatcherBuilder::backtracking` and, with `grok`, `GrokBuilder::backtracking_pattern` |
| `glob` | no | strmatch, globset | `strmatch::GlobMatcher`: globs lowered to byte operations, the rest through their regex translation |
| `parse-both-paths` | no | parse | `parse::both_paths::check`: a parser against the regex it replaces, for a corpus gate |
| `grok-meter` | no | grok | For tests: counts the bytes that missed field scans are charged for |

### Text and values

These read one kind of value out of text.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `time` | no | field, jiff, jiff-core, ahash | `time::parse` and `parse_any` read timestamps in many forms to an instant, and `time::render` writes one back |
| `time-tz` | no | time, and jiff's tz-system, tzdb-zoneinfo, tzdb-bundle-always and tz-fat | Zones by name, such as `Europe/Berlin`, for `time::TimeDefaults::zone`, in Java-style patterns and as `%Q` |
| [`convert`](convert.md) | no | thiserror | Field text to a typed value: `convert::parse_int`, `parse_float`, `parse_bool` and `parse_ip`, with `0x` hex and no octal, and `narrow` and `truncate` |
| [`domain`](domain.md) | no | psl | `domain::split`: a host name split at its public suffix into borrowed suffix, registrable and subdomain spans |
| `html` | no | - | `html::strip_html` gives a fragment's text in linear time: a newline per block tag, no `script`, `style` or comments, references decoded once |
| [`ua`](ua.md) | no | strmatch, serde | `ua::UaParser`: user agent strings read with a uap-core style rule table you pass in |
| [`uri`](uri.md) | no | memchr, thiserror | `uri::split` borrows a URI reference's parts, `uri::java::parts` gives `java.net.URI`'s, `uri::percent::decode` has three modes |
| [`uri-whatwg`](uri.md) | no | uri, url | `uri::whatwg::WhatwgUri` parses a URL as browsers do, with the known-port default. Not in `full`: url brings IDNA and ICU crates |
| `charset` | no | encoding_rs, thiserror | `charset::Transcoder` turns UTF-16 or a WHATWG code page to UTF-8 a chunk at a time. `charset::Charset` finds one by label or byte order mark |
| [`windows`](windows.md) | no | - | `windows::argv` and `normalized` split a Windows command line as the C runtime does, and `windows::powershell::args` does PowerShell's |

`time` reads the timestamp forms that [the field scanners](field.md) list. `TimeDefaults::zone` reads a zone name from the host's zoneinfo. A zone name in a Java-style pattern's text or in `time::ZoneNames` resolves through the tz database jiff bundles (about 200 KB), so every host reads it the same.

### Records and filters

These read fields out of records and filter on them.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`record`](record.md) | no | memchr, ahash, hashbrown, wide, sonic-rs on x86_64 and aarch64, serde_json raw values | `record::Record`: the value at a field path over raw JSON, a raw line, `parse::Fields` with `parse`, and XML with `xml` |
| [`expr`](expr.md) | no | strmatch, record, json | `expr::Program` lowers CEL filters to grippo's checks over any record, with cel's meaning and no CEL interpreter |
| [`expr-cel`](cel-fallback.md) | no | expr, cel with its `regex` and `parser_pratt` features, serde, jiff, jiff-core, jiff-tzdb, stacker | `Fallback::Cel` runs CEL `expr` doesn't lower on cel-rust, and `Program::engine` says which ran |
| [`expr-cel-pratt`](cel-fallback.md#parsing) | no | expr-cel, a cel with `Env::pratt_parser` (the hyperi-io/cel-rust fork, through a `[patch.crates-io]` line) | Every line the fallback parses goes through cel's Pratt parser, with the environment's macros |
| [`json`](json.md) | no | wide, ahash, hashbrown, memchr, thiserror | `json::depth_within` checks nesting without recursion. `Paths` and `LiteralRowSet` read many paths in one pass |
| `json-compare-number` | no | json, serde_json | `json::Compare::Number` compares numbers as serde_json prints them, and `json::number_form` gives that print for one number |

Without `expr-cel`, `Fallback::Cel` is a refusal naming the feature.

`json` also gives `json::KeyIndex`, which finds, strips and sets a record's top-level keys on the raw bytes ([top-level keys](json.md#top-level-keys)).

`expr-cel-pratt` builds only against a cel with `Env::pratt_parser`. Against crates.io cel the build fails with "no method named `pratt_parser` found". Features are additive, so once any crate in a workspace turns it on, that workspace's root `Cargo.toml` needs the `[patch.crates-io]` line from grippo's.

`grippo::number`, `Number` and `NumberReading` ([number readings](convert.md#number-readings)) build with `parse`, `record` or `time`.

### Framing

These split byte streams into records and back.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`framing`](framing.md) | no | parse, charset, ahash, wide | The `stream`, `container` and `json_pointer` framers, and `grippo::framing`: a sans-IO scanner and writer, with `frames` and `write_frames` |
| [`tokio`](framing.md#tokio) | no | framing, tokio, tokio-util, bytes, futures-core, futures-sink | A tokio-util codec for zero-copy `Bytes` records, async `frames` and `write_frames`, and [`grippo::tokio`](async.md#on-a-tokio-worker) |

`tokio` turns on tokio's `rt-multi-thread` and changes no sync item.

## Grok

Both features build on `parse` and `field`.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`grok`](grok.md) | no | parse, field, fancy-regex | Grok patterns expanded against grippo's library and run as a `Parser` |
| [`compose`](compose.md) | no | grok | Literals, field scanners, runs, choices and anchors joined into a `Parser` with no pattern text |

## Stock formats

Each is a `Parser` in `grippo::format`. [What each format reads and when `auto` picks it](formats.md) has the detail.

### Logs and events

The JSON-based formats (`gelf`, `hec` and `beats`) build on `format-ndjson`.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `format-syslog` | no | parse | `format::syslog::Syslog`, registered as `syslog` |
| `format-cef` | no | parse | `format::cef::Cef`, registered as `cef` |
| `format-leef` | no | parse | `format::leef::Leef`, registered as `leef` |
| `format-ndjson` | no | parse, ahash, wide, serde_json raw values, and sonic-rs on x86_64 and aarch64 | `format::ndjson::Ndjson`, registered as `ndjson`, and the `json_array` and `otlp_json` framers |
| `format-gelf` | no | format-ndjson | `format::gelf::Gelf`, registered as `gelf` |
| `format-hec` | no | format-ndjson | `format::hec::Hec`, registered as `hec` |
| `format-beats` | no | format-ndjson | `format::beats::Beats`, registered as `beats` |
| `format-cri` | no | parse | `format::cri::Cri`, registered as `cri` |
| `format-w3c` | no | parse | `format::w3c::W3c`, the W3C extended log format read a line at a time, its `#Fields:` names kept per file |
| `format-cloud` | no | parse | `format::cloud::CloudLog`: AWS load balancer, S3 and VPC flow log lines, as `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3` and `aws_vpc_flow` |
| `format-prometheus` | no | parse | `format::prometheus::Prometheus`, registered as `prometheus`, and `PrometheusReader`, which keeps a stream's `# TYPE`, `# HELP` and `# UNIT` lines |

### Delimited and structured text

The key=value, CSV and dissect formats read delimited lines, and `format-access` builds a dissect parser from a web server's format string.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `format-xml` | no | parse, xml, ahash, hashbrown | `format::xml::Xml`, registered as `xml`: one XML document read into fields |
| `format-kv` | no | parse | `format::kv::Kv`, registered as `kv`, built from `KvConfig`, and `Kv::logfmt`, registered as `logfmt` |
| `format-kv-patterns` | no | format-kv, fancy-regex | `KvConfig`'s `pair_pattern`, `separator_pattern`, `next_key` and `escape`, run on the linear tiers |
| `format-csv` | no | parse | `format::csv::Csv`, built from `CsvConfig`, and `format::csv::CsvReader` for CSV fed in chunks |
| `format-dissect` | no | parse | `format::dissect::Dissect`, built from `DissectConfig` |
| `format-access` | no | format-dissect | `format::access::{nginx, apache}`: a web server's access log format string turned into a dissect parser |
| `format-uri` | no | parse, uri | `format::uri::Uri`, registered as `uri`: a URI reference's parts as fields |
| `format-query` | no | parse, uri | `format::query::Query`, registered as `query`: a query string or form body, percent-decoded |

`format-kv-patterns` pulls in fancy-regex so strmatch's backtracking tier can name a pattern that needs it. Without the feature, a `KvConfig` that sets one of those patterns is `KvConfigError::PatternsOff`.

### Config files and binary records

These read through a maintained crate, because they don't need grippo's speed. [What each reads](formats.md#config-and-binary-layers) has the detail.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `format-ini` | no | parse, configparser | `format::ini::Ini`, registered as `ini`, `properties` or `dotenv` by its `IniSyntax` |
| `format-yaml` | no | parse, noyalib | `format::yaml::Yaml`, registered as `yaml` |
| `format-toml` | no | parse, toml | `format::toml::Toml`, registered as `toml` |
| `format-http` | no | parse, httparse | `format::http::Http`, registered as `http` or `headers` by its `HttpKind` |
| `format-msgpack` | no | parse, rmp, rmpv | `format::msgpack::Msgpack`, registered as `msgpack`. With `framing`, the `msgpack` stream split cuts values sent back to back |
| `format-protobuf` | no | parse, prost, prost-reflect, base64 | `format::protobuf::Protobuf`, registered as `protobuf`, built from a descriptor set |
| `format-otlp` | no | format-protobuf | The `otlp_protobuf` framer, and `Protobuf::otlp` with the OTLP logs schema built in |

### Bundles

Three features turn on many formats at once.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `formats-native` | no | the `format-*` features that pull in no crate | cef, syslog, leef, csv, kv, dissect, cri, w3c, access, uri, query, prometheus and cloud |
| `formats-common` | no | format-cef, -cri, -gelf, -kv, -leef, -ndjson, -syslog, -xml | The formats a log pipeline reads most |
| `full` | no | every `format-*` and `decode-*` feature, `grok` and `backtracking` | Every format and decoder, for a build that wants them all |

Cargo can't turn a feature on from a chain string, so a build compiles only the formats you turn on. Turn on what your chains name, or `full`. A chain naming one the build left out fails when it compiles: `parse::Parsers` gives `ResolveError::Unknown`, since it holds what you registered and no more. `format::resolve_error(name)` gives `ResolveError::FeatureOff` naming the feature, such as `format-yaml` for `yaml`, so a registry of your own returns it for a name it doesn't hold. `format::missing_feature(name)` names the feature alone.

## Decoding

Each is a codec of `decode::Decoder`, a parser that hands on the bytes it decoded ([the decoding layers](parse.md#decoding-layers)). All are off by default, and each pulls in only its own crate.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `decode-base64` | no | parse | `Codec::Base64`, registered as `base64` and `base64url`, with SIMD steps on x86-64 and aarch64 |
| `decode-hex` | no | parse | `Codec::Hex`, registered as `hex`, with SIMD steps on x86-64 and aarch64 |
| `decode-gzip` | no | parse, flate2 with the zlib-rs backend | `Codec::Gzip`, registered as `gzip` |
| `decode-zlib` | no | parse, flate2 with the zlib-rs backend | `Codec::Zlib`, registered as `zlib` |
| `decode-zstd` | no | parse, zstd (the C libzstd, built from source) | `Codec::Zstd`, registered as `zstd`. It needs a C toolchain to build and doesn't build for wasm32 |
| `decode-snappy` | no | parse, snap | `Codec::Snappy` and `Codec::SnappyRaw`, registered as `snappy` and `snappy_raw` |
| `decode-text` | no | parse, charset | `Codec::Text(Charset)`, registered as `utf8`, `utf16le` and `utf16be`, with `charset:<label>` for any WHATWG code page |
| `decode-rsyslog` | no | parse | `Codec::Rsyslog`, registered as `rsyslog`: the control characters rsyslog escaped on receive, `#011` for a tab, put back |

## Scrub and XML

`scrub` has two add-ons. `xml` stands apart and reads documents.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`scrub`](scrub.md) | no | strmatch, record, windows, serde, toml, hmac, sha2, iban_validate, unicode-security, zeroize | `scrub::Scrubber` with secret, field, text and PII layers, `scrub_json_with` over raw JSON, and `[rules.command]` rules |
| `scrub-json` | no | scrub, serde_json | `Scrubber::scrub_value_with`: a `serde_json::Value` scrubbed in place |
| `scrub-phone` | no | scrub, rlibphonenumber | International phone numbers in the PII layer |
| [`xml`](xml.md) | no | quick-xml, charset, ahash, hashbrown, memchr, serde, thiserror | `xml::XmlRecords`, `xml::to_records` and `xml::to_json`, and `xml::Paths`: many paths read from one document in one pass |

The `[rules.command]` rules read a Windows command's words.

## Logs and metrics

Both emit through their facades. The application installs the subscriber and the recorder.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `tracing` | no | tracing, the facade | Log lines, such as the regex fall-through WARN under target `grippo::strmatch` |
| `metrics` | no | metrics, the facade | Counters, such as `grippo_strmatch_regex_fallback_total` and the parse counters |

## Macros

The `macros` feature adds `grippo::pattern!` and `grippo::glob!`, which check a fixed pattern when your crate compiles, and `grippo::grok!`, which compiles a grok pattern to Rust. They expand through the `grippo-macros` crate, so add `grippo-macros` beside `grippo` at the same version. The code each writes needs `strmatch`, `glob` and `grok` on. See [compile-time checks for patterns and globs](strmatch.md#globs-and-compile-time-checks) and [compiling a grok pattern at build time](grok.md#compiled-at-build-time).
