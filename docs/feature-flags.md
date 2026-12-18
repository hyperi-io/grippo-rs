# Feature flags

The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`. No feature needs a network or TLS, and only `tokio` pulls in an async runtime. `crates/grippo/Cargo.toml` is the source for this table.

Each row is one feature, sorted by name. The third column lists the features and optional crates it turns on. memchr, serde, thiserror and xxhash-rust are always built, so no row lists them.

| Feature | Default | Pulls in | Gives you |
| --- | --- | --- | --- |
| [`backtracking`](strmatch.md#tiers) | `false` | strmatch, fancy-regex | Lookaround and backreferences, on fancy-regex |
| `charset` | `false` | encoding_rs | `charset::Transcoder` and `Charset`, UTF-16 and code pages to UTF-8 |
| [`compose`](compose.md) | `false` | grok | Parsers joined from literals, field scanners, runs, choices and anchors |
| [`convert`](convert.md) | `false` | - | `convert::parse_int`, `parse_float`, `parse_bool` and `parse_ip` |
| `decode-base64` | `false` | parse | `Codec::Base64`, as `base64` and `base64url` |
| `decode-gzip` | `false` | parse, flate2 | `Codec::Gzip`, as `gzip` |
| `decode-hex` | `false` | parse | `Codec::Hex`, as `hex` |
| `decode-rsyslog` | `false` | parse | `Codec::Rsyslog`, as `rsyslog` |
| `decode-snappy` | `false` | parse, snap | `Codec::Snappy` and `Codec::SnappyRaw`, as `snappy` and `snappy_raw` |
| `decode-text` | `false` | parse, charset | `Codec::Text(Charset)`, as `utf8`, `utf16le`, `utf16be` and `charset:<label>` |
| `decode-zlib` | `false` | parse, flate2 | `Codec::Zlib`, as `zlib` |
| `decode-zstd` | `false` | parse, zstd | `Codec::Zstd`, as `zstd`, with no wasm32 build |
| [`domain`](domain.md) | `false` | psl | `domain::split`, a host name cut at its public suffix |
| [`expr`](expr.md) | `false` | strmatch, record, json | `expr::Program`, CEL filters lowered to grippo's checks |
| [`expr-cel`](cel-fallback.md) | `false` | expr, cel, jiff, jiff/tzdb-bundle-always, jiff-core, jiff-tzdb, stacker | The CEL fallback on cel-rust, with `expr::parse` and `expr::check` |
| [`expr-cel-pratt`](cel-fallback.md#parsing) | `false` | expr-cel | Every fallback line parsed through cel's Pratt parser |
| [`field`](field.md) | `false` | regex-syntax | `field::FIELDS`, `field::Edge` and the `grippo::ip` networks and ranges |
| `format-access` | `false` | format-dissect | `format::access::{nginx, apache}`, from a web server's log format string |
| `format-beats` | `false` | format-ndjson | `format::beats::Beats`, as `beats` |
| `format-cef` | `false` | parse | `format::cef::Cef`, as `cef` |
| `format-cloud` | `false` | parse | `format::cloud::CloudLog`, as `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3` and `aws_vpc_flow` |
| `format-cri` | `false` | parse | `format::cri::Cri`, as `cri` |
| `format-csv` | `false` | parse | `format::csv::Csv`, and `CsvReader` for CSV fed in chunks |
| `format-dissect` | `false` | parse | `format::dissect::Dissect` |
| `format-gelf` | `false` | format-ndjson | `format::gelf::Gelf`, as `gelf` |
| `format-hec` | `false` | format-ndjson | `format::hec::Hec`, as `hec` |
| `format-http` | `false` | parse, httparse | `format::http::Http`, as `http` or `headers` |
| `format-ini` | `false` | parse, configparser | `format::ini::Ini`, as `ini`, `properties` or `dotenv` |
| `format-kv` | `false` | parse | `format::kv::Kv`, as `kv`, and `Kv::logfmt`, as `logfmt` |
| `format-kv-patterns` | `false` | format-kv, fancy-regex | `KvConfig`'s `pair_pattern`, `separator_pattern`, `next_key` and `escape` |
| `format-leef` | `false` | parse | `format::leef::Leef`, as `leef` |
| `format-msgpack` | `false` | parse, rmp, rmpv | `format::msgpack::Msgpack`, as `msgpack`, and with `framing` its stream split |
| `format-ndjson` | `false` | parse, ahash, wide, sonic-rs, serde_json/raw_value | `format::ndjson::Ndjson`, as `ndjson`, and the `json_array` and `otlp_json` framers |
| `format-otlp` | `false` | format-protobuf | The `otlp_protobuf` framer, and `Protobuf::otlp`, as `otlp` |
| `format-prometheus` | `false` | parse | `format::prometheus::Prometheus`, as `prometheus`, and `PrometheusReader` |
| `format-protobuf` | `false` | parse, base64, prost, prost-reflect | `format::protobuf::Protobuf`, as `protobuf`, from a descriptor set |
| `format-query` | `false` | parse, uri | `format::query::Query`, as `query` |
| `format-syslog` | `false` | parse | `format::syslog::Syslog`, as `syslog` and `syslog_nopri` |
| `format-toml` | `false` | parse, toml | `format::toml::Toml`, as `toml` |
| `format-uri` | `false` | parse, uri | `format::uri::Uri`, as `uri` |
| `format-w3c` | `false` | parse | `format::w3c::W3c`, the W3C extended log format |
| `format-xml` | `false` | parse, xml, ahash, hashbrown | `format::xml::Xml`, as `xml` |
| `format-yaml` | `false` | parse, noyalib | `format::yaml::Yaml`, as `yaml` |
| `formats-common` | `false` | format-cef, -cri, -gelf, -kv, -leef, -ndjson, -syslog, -xml | The formats a log pipeline reads most |
| `formats-native` | `false` | format-cef, -syslog, -leef, -csv, -kv, -dissect, -cri, -w3c, -access, -uri, -query, -prometheus, -cloud | Every format that pulls in no crate |
| [`framing`](framing.md) | `false` | parse, charset, ahash, wide | The `stream`, `container` and `json_pointer` framers, and `grippo::framing` |
| `full` | `false` | every `format-*` and `decode-*` feature, grok, backtracking | Every format and decoder |
| `glob` | `false` | strmatch, globset | `strmatch::GlobMatcher`, globs lowered to byte operations |
| [`grok`](grok.md) | `false` | parse, field, fancy-regex | Grok patterns expanded and run as a `Parser` |
| `grok-meter` | `false` | grok | For tests: the bytes that missed field scans are charged for |
| `html` | `false` | - | `html::strip_html`: a newline per block tag, no `script`, `style` or comments, references decoded once |
| [`json`](json.md) | `false` | ahash, hashbrown, wide | `json::depth_within`, `Paths`, `LiteralRowSet` and `KeyIndex` |
| `json-compare-number` | `false` | json, serde_json | `json::Compare::Number` and `json::number_form` |
| `macros` | `false` | - | `grippo::pattern!`, `glob!` and `grok!` |
| `metrics` | `false` | metrics | Counters, such as `grippo_strmatch_regex_fallback_total` |
| [`parse`](parse.md) | `true` | strmatch, ahash, hashbrown, serde_json | The `Parser` trait, the chain driver, framing and the config types |
| `parse-both-paths` | `false` | parse | `parse::both_paths::check`, a parser against the regex it replaces |
| [`record`](record.md) | `false` | ahash, hashbrown, wide, sonic-rs, serde_json | `record::Record`, the value at a field path over JSON, a line or XML |
| `schemars` | `false` | parse, schemars | JSON Schema for the parse config types |
| [`scrub`](scrub.md) | `false` | strmatch, record, windows, hmac, iban_validate, sha2, toml, unicode-security, zeroize | `scrub::Scrubber`, with secret, field, text and PII layers, and `[rules.command]` rules for Windows commands |
| `scrub-json` | `false` | scrub | `Scrubber::scrub_value_with`, a `serde_json::Value` scrubbed in place |
| `scrub-phone` | `false` | scrub, rlibphonenumber | International phone numbers in the PII layer |
| [`strmatch`](strmatch.md) | `true` | aho-corasick, regex-automata, regex-syntax | Regexes on the cheapest engine that gives the same answer, and signature sets |
| `time` | `false` | field, jiff, jiff-core, ahash | `time::parse`, `parse_any` and `render` |
| `time-tz` | `false` | time, jiff/tz-system, jiff/tzdb-zoneinfo, jiff/tzdb-bundle-always, jiff/tz-fat | Zones by name, such as `Europe/Berlin` |
| [`tokio`](framing.md#tokio) | `false` | framing, tokio, tokio/rt-multi-thread, tokio-util, bytes, futures-core, futures-sink | A tokio-util codec, async `frames` and `write_frames`, and `grippo::tokio` |
| `tracing` | `false` | tracing | Log lines, such as the regex fall-through WARN under target `grippo::strmatch` |
| [`ua`](ua.md) | `false` | strmatch | `ua::UaParser`, user agents read with a rule table you pass in |
| [`uri`](uri.md) | `false` | - | `uri::split`, `uri::java::parts` and `uri::percent::decode` |
| `uri-whatwg` | `false` | uri, url | `uri::whatwg::WhatwgUri`, a URL parsed as browsers do. Not in `full`: url brings IDNA and ICU crates |
| [`windows`](windows.md) | `false` | - | `windows::argv`, `windows::normalized` and `windows::powershell::args` |
| [`xml`](xml.md) | `false` | charset, quick-xml, ahash, hashbrown | `xml::XmlRecords`, `to_records`, `to_json` and `xml::Paths` |

sonic-rs builds on x86_64 and aarch64 only, which is where `record` and `format-ndjson` use it.


- `StrMatcherBuilder::backtracking` needs the `backtracking` feature. It takes a plain regex the linear engine rejects, and with `grok` `GrokBuilder::backtracking_pattern` does the same for a grok pattern.
- Without `expr-cel`, `Fallback::Cel` is a refusal naming the feature. `expr-cel-pratt` builds only against a cel with `Env::pratt_parser`, which grippo's `[patch.crates-io]` line takes from the hyperi-io/cel-rust fork. Against crates.io cel the build fails with "no method named `pratt_parser` found". Features are additive, so once any crate in a workspace turns it on, that workspace's root `Cargo.toml` needs the same line.
- `format-kv-patterns` pulls in fancy-regex so strmatch's backtracking tier can name a pattern that needs it. Without it, a `KvConfig` that sets one of those patterns is `KvConfigError::PatternsOff`.
- `format-ini` to `format-otlp` read config files and binary records through a maintained crate, because they don't need grippo's speed. See [what each reads](formats.md#config-and-binary-layers).
- `time` reads the timestamp forms that [the field scanners](field.md) list. With `time-tz`, `time::TimeDefaults::zone` holds a `TimeZone` you build, and `TimeZone::get("Europe/Berlin")` reads the host's zoneinfo. `time::ZoneNames` resolves zone ids through the tz database jiff bundles (about 200 KB), so every host reads them the same. With only `time`, `ZoneNames` is empty and ids don't resolve.
- `tokio` turns on tokio's `rt-multi-thread` and changes no sync item. [`grippo::tokio`](async.md#on-a-tokio-worker) holds `sized`, `off_worker` and `build`.
- `pattern!` needs `strmatch`, `glob!` needs `glob` and `grok!` needs `grok`. The macros expand through the `grippo-macros` crate, so add `grippo-macros` beside `grippo` at the same version. See [compile-time checks for patterns and globs](strmatch.md#globs-and-compile-time-checks) and [compiling a grok pattern at build time](grok.md#compiled-at-build-time).
- `tracing` and `metrics` emit through their facades, and the application installs the subscriber and the recorder.

`grippo::number`, `Number` and `NumberReading` ([number readings](convert.md#number-readings)) build with `parse`, `record` or `time`.

Each `decode-*` feature is a codec of `decode::Decoder`, which hands on the bytes it decoded ([the decoding layers](parse.md#decoding-layers)). Cargo can't turn a feature on from a chain string, so a chain naming a format or decoder the build left out fails when it compiles. Turn on what your chains name, or `full`. `parse::Parsers` gives `ResolveError::Unknown`, since it holds what you registered and no more. `format::resolve_error(name)` gives `ResolveError::FeatureOff` naming the feature, such as `format-yaml` for `yaml`, so a registry of your own returns it for a name it doesn't hold. `format::missing_feature(name)` names the feature alone.
