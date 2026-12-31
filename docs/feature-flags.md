# Feature flags

The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`. No feature needs a network or TLS, and only `tokio` pulls in an async runtime. `crates/grippo/Cargo.toml` is the source for both tables.

## Library features

Everything that isn't a stock format or a decoder:

<details>
<summary>Library features</summary>

| Feature | Default | Gives you |
| --- | --- | --- |
| [`backtracking`](strmatch.md#backtracking) | `false` | Lookaround and backreferences, on `fancy-regex` |
| `charset` | `false` | `charset::Transcoder`: UTF-16 and code pages to UTF-8 |
| [`check`](grok-reference.md#check-your-own-field) | `false` | For tests: `check::field`, `check::function` (`expr-cel`) |
| [`compose`](compose.md) | `false` | Parsers joined from field scanners, with no pattern text |
| [`convert`](convert.md) | `false` | Field text to a typed integer, float, boolean or IP address |
| [`domain`](domain.md) | `false` | `domain::split`, a host name at its public suffix |
| [`expr`](expr.md) | `false` | `expr::Program`: CEL filters with no interpreter |
| [`expr-cel`](cel-fallback.md) | `false` | CEL that `expr` can't [lower](expr.md), run on cel-rust |
| [`expr-cel-pratt`](expr-reference.md#parsing) | `false` | Pratt parsing with the environment's macros and offsets |
| [`field`](field.md) | `false` | `field::FIELDS`, `field::Edge` and `grippo::ip` |
| [`framing`](framing.md) | `false` | The `stream`, `container` and `json_pointer` framers |
| `full` | `false` | Every format and decoder, `grok` and `backtracking` |
| `glob` | `false` | `strmatch::GlobMatcher`: globs on the cheapest engine |
| [`grok`](grok.md) | `false` | Grok as a `Parser`, and [`grok_crate`](grok-crate.md) |
| `grok-meter` | `false` | For tests: bytes charged to missed field scans |
| `html` | `false` | `html::strip_html`, an HTML fragment's text |
| [`json`](json.md) | `false` | `json::depth_within`, `Paths`, `LiteralRowSet`, `KeyIndex` |
| `json-compare-number` | `false` | `json::Compare::Number` and `json::number_form` |
| `macros` | `false` | `grippo::pattern!`, `glob!` and `grok!` |
| `metrics` | `false` | Counters, such as `grippo_strmatch_regex_fallback_total` |
| [`parse`](parse.md) | `true` | The `Parser` trait, chain driver and config types |
| `parse-both-paths` | `false` | `parse::both_paths::check`, a parser against its regex |
| [`record`](record.md) | `false` | `record::Record`, a value by field path |
| [`regex`](regex.md) | `false` | `grippo::regex`: the regex crate's API, `&str` and `&[u8]` |
| `schemars` | `false` | JSON Schema for the parse config types |
| [`scrub`](scrub.md) | `false` | `scrub::Scrubber`, with secret, field, text and PII layers |
| `scrub-json` | `false` | `Scrubber::scrub_value_with` for a `serde_json::Value` |
| `scrub-phone` | `false` | Phone numbers in the PII layer (needs `protoc`) |
| [`semver`](grok-reference.md#versions) | `false` | `%{SEMVER}`, CEL [`semver()`](cel-fallback.md#versions) |
| [`strmatch`](strmatch.md) | `true` | Regexes on the cheapest engine, and signature sets |
| `time` | `false` | `time::parse`, `parse_any` and `render` |
| `time-tz` | `false` | Zones by name, such as `Europe/Berlin` |
| [`tokio`](framing.md#tokio) | `false` | A tokio-util codec, async framing and `grippo::tokio` |
| `tracing` | `false` | Log lines, such as the regex fall-through WARN |
| [`ua`](ua.md) | `false` | `ua::UaParser`, from a rule table you pass in |
| [`uri`](uri.md) | `false` | `uri::split`, `uri::java::parts` and `uri::percent::decode` |
| `uri-whatwg` | `false` | `uri::whatwg::WhatwgUri`, not in `full` |
| [`windows`](windows.md) | `false` | `windows::argv` and `windows::powershell::args` |
| [`xml`](xml.md) | `false` | `xml::XmlRecords`, `to_records`, `to_json` and `Paths` |

</details>

- `StrMatcherBuilder::backtracking` comes with `backtracking`, and `format-kv-patterns` turns it on too. `GrokBuilder::backtracking_pattern` needs `backtracking` with `grok`.
- Without `expr-cel`, `Fallback::Cel` is a refusal naming the feature. `expr-cel` also gives `expr::parse` and `expr::check`. `expr-cel-pratt` builds only against a cel with `Env::pratt_parser`, which grippo's `[patch.crates-io]` line takes from the hyperi-io/cel-rust fork. Features are additive, so once any crate in a workspace turns it on, that workspace's root `Cargo.toml` needs the same line.
- `time` reads the timestamp forms that [the field scanners](field.md) list. `time::TimeDefaults::zone` is a jiff `TimeZone`, UTC by default, and `TimeZone::get("Europe/Berlin")` needs `time-tz`. `time::ZoneNames` resolves zone ids through the tz database jiff bundles, so every host reads them the same, and with only `time` it is empty.
- `tokio` turns on tokio's `rt-multi-thread` and changes no sync item. [`grippo::tokio`](async.md#on-a-tokio-worker) holds `sized`, `off_worker` and `build`.
- `pattern!` needs `strmatch`, `glob!` needs `glob` and `grok!` needs `grok`. The macros expand through the `grippo-macros` crate, so add `grippo-macros` beside `grippo` at the same version. See [compile-time checks for patterns and globs](strmatch.md#globs-and-compile-time-checks) and [compiling a grok pattern at build time](grok.md#compiled-at-build-time).
- `tracing` and `metrics` emit through their facades, and the application installs the subscriber and the recorder. `grippo::number` and `NumberReading` ([number readings](convert.md#number-readings)) build with `parse`, `record` or `time`.

## Formats and decoders

The `format-*` and `decode-*` features, and two bundles:

<details>
<summary>Format and decoder features</summary>

| Feature | Default | Gives you |
| --- | --- | --- |
| `decode-base64` | `false` | `Codec::Base64`, as `base64` and `base64url` |
| `decode-gzip` | `false` | `Codec::Gzip`, as `gzip` |
| `decode-hex` | `false` | `Codec::Hex`, as `hex` |
| `decode-rsyslog` | `false` | `Codec::Rsyslog`, as `rsyslog` |
| `decode-snappy` | `false` | `Codec::Snappy` and `Codec::SnappyRaw` |
| `decode-text` | `false` | `Codec::Text`: UTF-16 and WHATWG code pages |
| `decode-zlib` | `false` | `Codec::Zlib`, as `zlib` |
| `decode-zstd` | `false` | `Codec::Zstd`, as `zstd`, with no wasm32 build |
| `format-access` | `false` | `format::access::{nginx, apache}`, from a format string |
| `format-beats` | `false` | `format::beats::Beats`, as `beats` |
| `format-cef` | `false` | `format::cef::Cef`, as `cef` |
| `format-cloud` | `false` | `CloudLog`: AWS load balancer, S3 and VPC flow lines |
| `format-cri` | `false` | `format::cri::Cri`, as `cri` |
| `format-csv` | `false` | `format::csv::Csv`, and `CsvReader` for chunks |
| `format-dissect` | `false` | `format::dissect::Dissect` |
| `format-gelf` | `false` | `format::gelf::Gelf`, as `gelf` |
| `format-hec` | `false` | `format::hec::Hec`, as `hec` |
| `format-http` | `false` | `format::http::Http`, as `http` or `headers` |
| `format-ini` | `false` | `format::ini::Ini`, as `ini`, `properties` or `dotenv` |
| `format-kv` | `false` | `format::kv::Kv`, as `kv`, and `Kv::logfmt` |
| `format-kv-patterns` | `false` | `KvConfig` pattern fields, such as `pair_pattern` |
| `format-leef` | `false` | `format::leef::Leef`, as `leef` |
| `format-msgpack` | `false` | `format::msgpack::Msgpack`, as `msgpack` |
| `format-ndjson` | `false` | `format::ndjson::Ndjson`, as `ndjson` |
| `format-otlp` | `false` | `otlp_protobuf` framer and `Protobuf::otlp` |
| `format-prometheus` | `false` | `format::prometheus::Prometheus`, as `prometheus` |
| `format-protobuf` | `false` | `format::protobuf::Protobuf`, from a descriptor set |
| `format-query` | `false` | `format::query::Query`, as `query` |
| `format-syslog` | `false` | `format::syslog::Syslog`, as `syslog` and `syslog_nopri` |
| `format-toml` | `false` | `format::toml::Toml`, as `toml` |
| `format-uri` | `false` | `format::uri::Uri`, as `uri` |
| `format-w3c` | `false` | `format::w3c::W3c`, W3C extended logs |
| `format-xml` | `false` | `format::xml::Xml`, as `xml` |
| `format-yaml` | `false` | `format::yaml::Yaml`, as `yaml` |
| `formats-common` | `false` | CEF, CRI, GELF, KV, LEEF, NDJSON, syslog and XML |
| `formats-native` | `false` | Every format grippo parses without a parser crate |

</details>

- A `KvConfig` that sets a pattern is `KvConfigError::PatternReading` under line reading. Otherwise it needs `format-kv-patterns`, and without it the error is `PatternsOff`. With it, the patterns run on the linear tiers, and one that needs backtracking is `KvConfigError::Backtracking` under `pairs`. `reading: elasticsearch` takes lookbehind at the start of a pattern and lookahead at its end. The feature turns on `StrMatcherBuilder::backtracking` only to tell a rejected pattern from a broken one.
- `format-http`, `format-ini`, `format-msgpack`, `format-otlp`, `format-protobuf`, `format-toml` and `format-yaml` read config files and binary records through a maintained crate. See [what each reads](formats-data-reference.md#config-and-binary-layers).

Each `decode-*` feature is a codec of `decode::Decoder`, which hands on the bytes it decoded ([the decoding layers](parse.md#decoding-layers)). Cargo can't turn a feature on from a chain string, so a chain naming a format or decoder the build left out is rejected when you compile the parse plan. Turn on what your chains name, or `full`. [Some you also register](formats.md#the-parsers), such as `yaml` and `logfmt`. `parse::Parsers` gives `ResolveError::Unknown`, since it holds what you registered and no more. `format::resolve_error(name)` gives `ResolveError::FeatureOff` naming the feature, such as `format-yaml` for `yaml`, so a registry of your own returns it for a name it doesn't hold. `format::missing_feature(name)` names the feature alone.

## What a feature turns on

The format and decoder features turn on `parse`, and `format-gelf`, `format-hec` and `format-beats` turn on `format-ndjson`. `formats-native` turns on every format grippo parses without a parser crate, `formats-common` the formats in its row, and `full` every format and decoder with `grok` and `backtracking`. `semver` turns on `field`, `scrub` turns on `strmatch`, `record` and `windows`, and `tokio` turns on `framing`. `crates/grippo/Cargo.toml` lists what each feature turns on, crates included. `memchr`, `serde`, `thiserror` and `xxhash-rust` are always built.

See [how the parts fit together](architecture.md).
