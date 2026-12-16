# Feature flags

The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`. No feature needs a network or TLS, and only `tokio` pulls in an async runtime. `Cargo.toml` is the source for this table.

## Core

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `strmatch` | yes | thiserror, regex-syntax, regex-automata, aho-corasick, memchr | [strmatch.md](strmatch.md): regexes run on the cheapest engine that gives the same answer, and signature sets |
| `parse` | yes | strmatch, ahash, hashbrown, serde, serde_json | [parse.md](parse.md): the `Parser` trait, the chain driver, framing and the config types |
| `field` | no | memchr, regex-syntax | [field.md](field.md): `field::FIELDS`, the field scanners exact to their grok regex, and `field::Edge`, the lookarounds they check |
| `schemars` | no | parse, schemars | JSON Schema for the parse config types |
| `backtracking` | no | strmatch, fancy-regex | `StrMatcherBuilder::backtracking`: a plain regex the linear engine rejects, lookaround or a backreference, run on fancy-regex at the `Backtracking` tier. With `grok` it also adds `GrokBuilder::backtracking_pattern`. See [strmatch.md](strmatch.md#tiers) |
| `glob` | no | strmatch, globset | `strmatch::GlobMatcher`: globs lowered to byte operations, the rest through their regex translation |
| `time` | no | field, jiff, jiff-core, ahash | `time::parse` and `parse_any`: the grok timestamp forms, epoch numbers, Windows FILETIME and .NET tick counts, JSON `/Date()/`, TAI64N, RFC 2822, strptime formats in jiff's or chrono's dialect and Java-style date patterns to an instant, and the offset the text named. `time::render` writes an instant back out. See [field.md](field.md) |
| `time-tz` | no | time, and jiff's tz-system, tzdb-zoneinfo, tzdb-bundle-always and tz-fat | Zones by name for `time::TimeDefaults::zone`, such as `Europe/Berlin`, which `TimeZone::get` reads from the host's zoneinfo. A name in a Java-style pattern's text and `time::ZoneNames` resolve through the tz database jiff bundles (about 200 KB), never the host's, so every host reads them the same. `%Q` zone names in strptime formats, and IANA ids and `CST` or `IST` in a Java-style pattern's zone |
| `convert` | no | thiserror | [convert.md](convert.md): `convert::parse_int`, `parse_float`, `parse_bool` and `parse_ip`, field text to a typed value with `0x` hex and no octal, and `narrow` and `truncate` for a float already read |
| `domain` | no | psl | [domain.md](domain.md): `domain::split`, a host name split at its public suffix into borrowed suffix, registrable and subdomain spans |
| `html` | no | none | `html::strip_html`, the text of an HTML fragment: a newline for each block tag, nothing for an inline one, `script` and `style` bodies and comments dropped, and the HTML 4 character references decoded once, in time linear in the input |
| `ua` | no | strmatch, serde | [ua.md](ua.md): `ua::UaParser`, user agent strings read with a uap-core style rule table the caller passes in, answering as ua-parser 0.2.2 does |
| `uri` | no | memchr, thiserror | [uri.md](uri.md): `uri::split`, a URI reference split into borrowed parts, `uri::java::parts`, the parts `java.net.URI` reports with the `java.net.URL` fallback, and `uri::percent::decode` in form, URI and lenient modes |
| `uri-whatwg` | no | uri, url | [uri.md](uri.md): `uri::whatwg::WhatwgUri`, a URL parsed and normalized as browsers read it, with the known-port default. Not in `full`: url brings its IDNA and ICU crates |
| `charset` | no | encoding_rs, thiserror | `charset::Transcoder`: bytes in UTF-16 or a WHATWG code page turned to UTF-8 a chunk at a time, holding a half character across chunks. `charset::Charset` finds a charset by label or by byte order mark. `xml` and `decode-text` both build on it |
| `windows` | no | none | [windows.md](windows.md): `windows::argv` and `windows::normalized`, a Windows command line split into argument spans as the C runtime reads it, with the value each program receives, and `windows::powershell::args` and `normalized`, PowerShell command text read into words with its own dash and quote characters |
| `record` | no | memchr, ahash, hashbrown, wide, sonic-rs on x86_64 and aarch64, serde_json raw values | [record.md](record.md): `record::Record`, the value at a field path typed as cel types it, or which miss, over raw JSON, a raw line, `parse::Fields` with `parse`, and XML with `xml` |
| `expr` | no | strmatch, record, json | [expr.md](expr.md): `expr::Program`, CEL filter expressions lowered to grippo's checks over any record, with cel's meaning and no CEL interpreter |
| `expr-cel` | no | expr, cel 0.16.1 with its `regex` and `parser_pratt` features, serde, jiff, jiff-core, jiff-tzdb, stacker | [cel-fallback.md](cel-fallback.md): `Fallback::Cel`, CEL text `expr` doesn't lower run on cel-rust inside grippo, so a consumer runs no interpreter of its own. `Program::engine` says which ran. Without it, `Fallback::Cel` is a refusal naming the feature |
| `expr-cel-pratt` | no | expr-cel, a cel with `Env::pratt_parser` (the hyperi-io/cel-rust fork through a `[patch.crates-io]` line) | [cel-fallback.md](cel-fallback.md#parsing): every line the fallback parses goes through cel's Pratt parser with the environment's macros, not only the lines the stock Pratt parser reads as ANTLR does. Compiling the CEL conformance lines takes 79.3% fewer instructions with no fork and 83.0% fewer with this feature. Against crates.io cel 0.16.1 the build fails with "no method named `pratt_parser` found": features are additive, so once any crate in a workspace turns it on, that workspace's root `Cargo.toml` needs the `[patch.crates-io]` line from grippo's |
| `json` | no | wide, ahash, hashbrown, memchr, thiserror | [json.md](json.md): `json::depth_within(payload, max)`, whether untrusted JSON nests no deeper than a bound, checked without recursion. `json::Paths`, many field paths read from a raw record in one pass with no value tree, and `json::LiteralRowSet`, many `path equals literal` rows in one read. `json::KeyIndex`, a record's top-level keys found, stripped and set on the raw bytes ([json.md](json.md#top-level-keys)) |
| `json-compare-number` | no | json, serde_json | `json::Compare::Number`: a literal row that compares numbers as serde_json prints them, and `json::number_form`, that print for one number |
| `parse-both-paths` | no | parse | `parse::both_paths::check`: a parser against the regex it replaces, for a corpus gate |
| `grok-meter` | no | grok | For tests: counts the bytes that missed field scans are charged for |
| `framing` | no | parse, charset, ahash, wide | [framing.md](framing.md): the `stream` framer (LF, RFC 6587 octet counting mixed with LF, NUL, JSON values back to back, RFC 7464 sequences and one JSON array an element at a time), the `container` framer that joins CRI and json-file line pieces, the `json_pointer` framer, and `grippo::framing` for an app that owns its socket or file: a sans-IO scanner and writer, and `frames` and `write_frames` over `BufRead` and `Write` |
| `tokio` | no | framing, tokio, tokio-util, bytes, futures-core, futures-sink | [framing.md](framing.md#tokio): `grippo::framing::tokio`, a tokio-util codec giving zero-copy `Bytes` records and async `frames` and `write_frames`. [async.md](async.md#on-a-tokio-worker): `grippo::tokio`, `sized` and `off_worker` for a big record, `build` for an engine, with tokio's `rt-multi-thread`. Changes no sync item |

`grippo::number`, `Number` and `NumberReading` ([convert.md](convert.md#number-readings)), builds with `parse`, `record` or `time`.

## Grok

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `grok` | no | parse, field, fancy-regex | [grok.md](grok.md): grok patterns expanded against grippo's library and run as a `Parser` |
| `compose` | no | grok | [compose.md](compose.md): literals, field scanners, runs, choices and anchors joined into a `Parser` with no pattern text, giving the fields of the grok pattern each mirrors |

## Stock formats

Each is a `Parser` in `grippo::format`. [formats.md](formats.md) says what each reads and when `auto` picks it.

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
| `format-xml` | no | parse, xml, ahash, hashbrown | `format::xml::Xml`, registered as `xml`: one XML document read into fields |
| `format-kv` | no | parse | `format::kv::Kv`, registered as `kv`, built from `KvConfig`, and `Kv::logfmt`, registered as `logfmt` |
| `format-kv-patterns` | no | `format-kv`, fancy-regex, which strmatch's backtracking tier uses to name a pattern that needs it | `KvConfig`'s `pair_pattern`, `separator_pattern`, `next_key` and `escape`. Patterns run on the linear tiers. Without the feature a config that sets one is `KvConfigError::PatternsOff` |
| `format-csv` | no | parse | `format::csv::Csv`, built from `CsvConfig`, and `format::csv::CsvReader` for CSV fed in chunks |
| `format-dissect` | no | parse | `format::dissect::Dissect`, built from `DissectConfig` |
| `format-access` | no | format-dissect | `format::access::{nginx, apache}`: a web server's access log format string turned into a dissect parser |
| `format-uri` | no | parse, uri | `format::uri::Uri`, registered as `uri`: a URI reference's parts as fields |
| `format-query` | no | parse, uri | `format::query::Query`, registered as `query`: a query string or form body, percent-decoded |
| `format-prometheus` | no | parse | `format::prometheus::Prometheus`, registered as `prometheus`, and `PrometheusReader`, which keeps a stream's `# TYPE`, `# HELP` and `# UNIT` lines |
| `format-cloud` | no | parse | `format::cloud::CloudLog`: AWS load balancer, S3 and VPC flow log lines, registered as `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3` and `aws_vpc_flow` |
| `format-ini` | no | parse, configparser | `format::ini::Ini`, registered as `ini`, `properties` or `dotenv` by its `IniSyntax` |
| `format-yaml` | no | parse, noyalib | `format::yaml::Yaml`, registered as `yaml` |
| `format-toml` | no | parse, toml | `format::toml::Toml`, registered as `toml` |
| `format-http` | no | parse, httparse | `format::http::Http`, registered as `http` or `headers` by its `HttpKind` |
| `format-msgpack` | no | parse, rmp, rmpv | `format::msgpack::Msgpack`, registered as `msgpack`, and with `framing` the `msgpack` stream split: MessagePack values back to back, as Fluent forward sends them |
| `format-protobuf` | no | parse, prost, prost-reflect, base64 | `format::protobuf::Protobuf`, registered as `protobuf`, built from a descriptor set |
| `format-otlp` | no | format-protobuf | The `otlp_protobuf` framer, and `Protobuf::otlp` with the OTLP logs schema built in |
| `formats-native` | no | the `format-*` features that pull in no crate | cef, syslog, leef, csv, kv, dissect, cri, w3c, access, uri, query, prometheus and cloud |
| `formats-common` | no | format-cef, -cri, -gelf, -kv, -leef, -ndjson, -syslog, -xml | The eight formats a log pipeline reads most |
| `full` | no | every `format-*` and `decode-*` feature, `grok` and `backtracking` | Every format and decoder, for a build that wants them all |

The `format-ini` to `format-otlp` layers read config files and binary records through a maintained crate, because they don't need grippo's speed. [formats.md](formats.md#config-and-binary-layers) says what each reads.

Cargo can't turn a feature on from a chain string, so a build compiles only the formats you turn on. Turn on what your chains name, or `full`. A chain naming one the build left out fails when it compiles: `parse::Parsers` gives `ResolveError::Unknown`, since it holds what you registered and no more. `format::resolve_error(name)` gives `ResolveError::FeatureOff` naming the feature, such as `format-yaml` for `yaml`, so a registry of your own returns it for a name it doesn't hold. `format::missing_feature(name)` names the feature alone.

## Decoding

Each is a codec of `decode::Decoder`, a parser that hands on the bytes it decoded ([parse.md](parse.md#decoding-layers)). All are off by default, and each pulls in only its own crate.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `decode-base64` | no | parse | `Codec::Base64`, registered as `base64` and `base64url`, with SIMD steps on x86-64 and aarch64 |
| `decode-hex` | no | parse | `Codec::Hex`, registered as `hex`, with SIMD steps on x86-64 and aarch64 |
| `decode-gzip` | no | parse, flate2 with the zlib-rs backend | `Codec::Gzip`, registered as `gzip` |
| `decode-zlib` | no | parse, flate2 with the zlib-rs backend | `Codec::Zlib`, registered as `zlib` |
| `decode-zstd` | no | parse, zstd (the C libzstd, built from source) | `Codec::Zstd`, registered as `zstd`. It needs a C toolchain to build and doesn't build for wasm32 |
| `decode-snappy` | no | parse, snap | `Codec::Snappy` and `Codec::SnappyRaw`, registered as `snappy` and `snappy_raw` |
| `decode-text` | no | parse, charset | `Codec::Text(Charset)`, registered as `utf8`, `utf16le`, `utf16be` and `charset:windows-1252`, with `charset:<label>` for any other WHATWG code page |
| `decode-rsyslog` | no | parse | `Codec::Rsyslog`, registered as `rsyslog`: the control characters rsyslog escaped on receive, `#011` for a tab, put back |

## Scrub and XML

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `scrub` | no | strmatch, record, windows, serde, toml, hmac, sha2, iban_validate, unicode-security, zeroize | [scrub.md](scrub.md): `scrub::Scrubber`, with secret, field, text and PII layers, `scrub_json_with` over raw JSON, and `[rules.command]` rules that read a Windows command's words |
| `scrub-json` | no | scrub, serde_json | `Scrubber::scrub_value_with`: a `serde_json::Value` scrubbed in place |
| `scrub-phone` | no | scrub, rlibphonenumber | International phone numbers in the PII layer |
| `xml` | no | quick-xml, charset, ahash, hashbrown, memchr, serde, thiserror | [xml.md](xml.md): `xml::XmlRecords`, `xml::to_records` and `xml::to_json`, and `xml::Paths`, many paths read from one document in one pass with no tree |

## Logs and metrics

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| `tracing` | no | tracing, the facade | Log lines, such as the regex fall-through WARN under target `grippo::strmatch` |
| `metrics` | no | metrics, the facade | Counters, such as `grippo_strmatch_regex_fallback_total` and the parse counters |

Both emit through their facades. The application installs the subscriber and the recorder.

## Macros

The `macros` feature adds `grippo::pattern!` and `grippo::glob!`, which check a fixed pattern when your crate compiles, and `grippo::grok!`, which compiles a grok pattern to Rust. They expand through the `grippo-macros` crate, so add `grippo-macros` beside `grippo` at the same version. The code each writes needs `strmatch`, `glob` and `grok` on. See [strmatch.md](strmatch.md#globs-and-compile-time-checks) and [grok.md](grok.md#compiled-at-build-time).
