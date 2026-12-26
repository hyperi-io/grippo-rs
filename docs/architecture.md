# grippo architecture

grippo parses, matches and scrubs records for the application that links it. The caller passes bytes in and gets fields back in a sink it holds.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    span.edgeLabel:empty{display:none}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart TB
  accTitle: L3 Components -- grippo
  accDescr: A caller passes bytes to grippo. The parse driver hands a record to a format parser or a grok parser, and both read values with the field scanners. Grok takes its signatures from strmatch, and scrub its keyword pass. strmatch's regex tier, grok's fallback and scrub's rules run on the regex engine, a crate outside grippo. Fields go to the caller's sink.
  app("<b>Caller</b>")
  subgraph grippo["grippo"]
    direction LR
    parse[["<b>Parse driver</b>"]]
    scrub[["<b>Scrub</b>"]]
    xml("<b>XML</b>")
    format("<b>Stock formats</b>")
    grok[["<b>Grok</b>"]]
    field("<b>Field scanners</b>")
    strmatch[["<b>strmatch</b>"]]
  end
  sink("<b>Sink</b>")
  regex("<b>Regex engine</b><br/><span>regex-automata</span>")
  app -->|"bytes"| grippo
  parse --> format
  parse --> grok
  format --> field
  grok -->|"values"| field
  grok -->|"signatures"| strmatch
  scrub -->|"keywords"| strmatch
  grippo -->|"fields"| sink
  grippo -->|"patterns"| regex
  xml ~~~ scrub
  class app,sink,regex ext
  class parse,scrub,xml,format,grok,field,strmatch part
  %% merrow:begin
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
  style grippo fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  %% merrow:end
```

*Figure 1. L3 Components -- grippo. Caller and Sink belong to the application, and the regex engine is the `regex-automata` crate.* Up: [top of grippo-rs](../README.md). Down: [L4 Detail -- Module dependencies](#components), [L4 Detail -- Regex engine callers](#how-data-flows), [L4 Detail -- Chain parse](parse.md#the-driver), [L4 Detail -- Hop fallback](parse.md#misses-and-bounds), [L4 Detail -- Grok routes](grok.md), [L4 Detail -- Grok match, one pattern](grok-matching.md#how-a-line-is-matched), [L4 Detail -- Grok match, regex path](grok-matching.md#the-regex-path), [L4 Detail -- Scrub layers](scrub.md#layers), [L4 Detail -- Scrub secret rule](scrub.md#how-a-find-is-confirmed), [L4 Detail -- Strmatch classification](strmatch.md#classification), [L4 Detail -- Strmatch tier gate](strmatch.md#quality-gates-and-fall-through).

The [field scanners](field.md) and `strmatch` are the primitives, and everything above them is built from the two and the regex engine. One use isn't drawn: every parser's signature is a `Signature`, which `grippo::strmatch` re-exports from the signature module. The formats and the parse driver read it from that module, and the formats use `strmatch` only with the `format-kv-patterns` feature. The `patterns` arrow is three separate callers, drawn in Figure 2.

## How data flows

1. The caller hands a record's bytes to the Parse driver, text to Scrub, or a document to XML.
2. The Parse driver picks a parser for the record: the one the source's chain names, or, where the chain says `auto`, the candidates with a signature that fires.
3. A format parser or a grok parser reads the record and writes fields to the Sink. One that reads an envelope returns the body's span, and the driver runs the chain's next hop on it, or on a value the parser wrote. A decoder returns the bytes it decoded, and the next hop reads those.
4. Format and grok parsers read typed values with the field scanners. A grok pattern list that doesn't all [lower](grok.md#what-lowers-to-native-steps), or a line its native steps can't settle, goes to the regex engine on `regex-automata`. A match that fails a lookaround check goes to `fancy-regex`. grok takes its signatures from `strmatch`.
5. Scrub picks its rules with one `strmatch` signature pass, runs each rule's regex on `regex-automata`, and returns a masked copy and a report by rule.
6. XML is called directly and returns JSON records.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    span.edgeLabel:empty{display:none}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart LR
  accTitle: L4 Detail -- Regex engine callers
  accDescr: Three parts of grippo run the regex engine. strmatch runs a pattern no cheaper tier can take, grok runs a pattern or line its native steps can't settle, and scrub runs its rules and PII patterns.
  strmatch("<b>strmatch</b><br/><span>Regex tier</span>")
  grok("<b>Grok</b><br/><span>exact fallback</span>")
  scrub("<b>Scrub</b><br/><span>rules and PII checks</span>")
  regex("<b>Regex engine</b><br/><span>regex-automata</span>")
  strmatch -->|"patterns"| regex
  grok -->|"fallback"| regex
  scrub -->|"rules"| regex
  class regex ext
  class strmatch,grok,scrub part
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
```

*Figure 2. L4 Detail -- Regex engine callers.* Up: [L3 Components -- grippo](architecture.md).

Formats nest, so one record can pass through several parsers, each reading the body or a value the last one handed on. See [the loop in the driver](parse.md#the-driver).

## Components

The parts in Figure 1, each linked to its page.

| Part | Role |
| --- | --- |
| [Parse driver](parse.md) | Runs a source's chain of parsers and decoders |
| [Stock formats](formats.md) | Parsers for log, config and binary formats |
| [Grok](grok.md) | Runs a grok pattern as native steps or compiled code |
| [Scrub](scrub.md) | Masks secrets, credential fields and personal data |
| [XML](xml.md) | Turns XML documents into JSON records |
| [Field scanners](field.md) | Typed scanners exact to their grok regex, and timestamps |
| [`strmatch`](strmatch.md) | Regexes on the cheapest engine, and signature sets |

Grok falls back to the regex engine, and its signatures are `strmatch`'s.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    span.edgeLabel:empty{display:none}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart LR
  accTitle: L4 Detail -- Module dependencies
  accDescr: The format and decode modules build on parse, and grok builds on parse and on field, which also holds time. Scrub, expr and ua build on strmatch. Parse and strmatch both build on signature, and strmatch's regex tier runs on the regex engine. Each box names the feature that gates it.
  format("<b>format, decode</b><br/><span>parse, decode-*</span>")
  grok("<b>grok</b><br/><span>grok</span>")
  scrub("<b>scrub</b><br/><span>scrub</span>")
  expr("<b>expr</b><br/><span>expr</span>")
  ua("<b>ua</b><br/><span>ua</span>")
  parse("<b>parse</b><br/><span>parse</span>")
  field("<b>field, time</b><br/><span>field, time</span>")
  strmatch("<b>strmatch</b><br/><span>strmatch</span>")
  signature("<b>signature</b><br/><span>strmatch</span>")
  regex("<b>Regex engine</b><br/><span>regex-automata</span>")
  format --> parse
  grok --> parse
  grok --> field
  scrub --> strmatch
  expr --> strmatch
  ua --> strmatch
  parse -->|"signatures"| signature
  strmatch -->|"signatures"| signature
  strmatch -->|"patterns"| regex
  class regex ext
  class format,grok,scrub,expr,ua,parse,field,strmatch,signature part
  %% merrow:begin
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
  %% merrow:end
```

*Figure 3. L4 Detail -- Module dependencies. Signature is its own module, which `grippo::strmatch` re-exports. Grok's fallback and scrub's rules run on the regex engine. XML builds on text, and `json` builds on core and kernel alone.* Up: [L3 Components -- grippo](architecture.md).

## Modules

grippo publishes as one crate, `grippo`, with `grippo-macros` beside it for the macros. The code sits in private modules under `crates/grippo/src/sub/`, and the crate root re-exports their public items by name. Those root paths are the contract, so an item can move between modules with no consumer edit.

<details>
<summary>Every module, with the features that build it</summary>

| Module | Holds | Built by |
| --- | --- | --- |
| `check` | Checks for a field or a CEL function you write | `check`, and `expr-cel` for a function |
| `core` | Tier, cost table, field paths, `Hint`, `Miss`, `Classify` | always |
| `expr` | CEL lowered to grippo's checks | `expr` |
| `field` | Field scanners and timestamps | `field`, `format-cri` or `format-syslog` |
| `formats` | The stock format parsers and decoders | `parse` |
| `framing` | One input to many records and back | `parse` |
| `grok` | Grok lowered to native steps, the stock library, compose | `grok` |
| `grok_patterns` | The common grok pattern definitions, as text | `grok` |
| `json` | Raw JSON: depth guard, paths, key edits, literal index | `json`, `record`, `framing` or `format-ndjson` |
| `kernel` | SIMD byte scans, base64 and hex steps, JSON string writing | always |
| `parser` | The `Parser` trait, field sinks, results, `Resolve` | `parse` |
| `plan` | `ParsePlan`: chains, config, detection, capture, trace | `parse` |
| `record` | A record read by field path | `record` |
| `registry` | Which formats a build has, and `FeatureOff` | `parse` |
| `scrub` | Secret, credential and PII redaction | `scrub` |
| `signature` | Literal signatures and signature sets | `strmatch` |
| `strmatch` | Regex, glob and replace on the cheapest engine | `strmatch` |
| `text` | Text helpers: charsets, HTML, URIs, names and escapes | always, some parts behind a feature |
| `tzdb` | The tz database jiff bundles | `time` or `expr-cel` |
| `ua` | User agents, operating systems and devices | `ua` |
| `xml` | XML to JSON records, many paths in one pass | `xml` |

In every build `text` escapes line breaks, splits and joins code names, collapses white space and expands `${NAME}` references. `charset`, `convert`, `domain`, `html`, `uri` and `windows` each add a part.

</details>

The upstream licence for `grok_patterns` is in `crates/grippo/LICENSES/`. A hook one module calls in another is `#[doc(hidden)] pub`, outside the contract.

The repository has these crates.

| Crate | What it is | Published |
| --- | --- | --- |
| `grippo` | The library | yes |
| `grippo-bench` | The benchmarks | no |
| `grippo-macros` | `pattern!`, `glob!` and `grok!` | yes |
| `grippo-py` | The Python binding, as `grippo` on PyPI | yes |
| `grippo-testkit` | Test corpus and Windows lab helpers | no |

`grippo-macros` depends on `grippo` with `grok` and `glob`. `grippo-py` is built by maturin outside the cargo workspace.

### Why one crate

Cargo can't publish crates nested inside one crate as a single package. So the parts live as modules under `src/sub/`, each behind its own features. `grippo-macros` is the one extra crate because a proc macro has to be its own.

## External dependencies

Every dependency except `memchr`, `serde`, `thiserror` and `xxhash-rust` is an optional crate behind a feature. None is a service: grippo opens no network connection, has no TLS and pulls in an async runtime only with `tokio`.

<details>
<summary>Every external crate, grouped by use</summary>

| Crates | Use |
| --- | --- |
| `ahash`, `hashbrown`, `indexmap` | Hash maps and sets for parse, record, XML, JSON and CEL |
| `aho-corasick`, `memchr` | Literal-set and byte scans |
| `cel`, `stacker` | The CEL fallback, and stack growth for its parser |
| `configparser`, `noyalib`, `httparse`, `rmp`, `rmpv` | The INI, YAML, HTTP and MessagePack formats |
| `fancy-regex` | The backtracking engine, and grok's lookaround checks |
| `flate2`, `snap`, `zstd` | The gzip, zlib, snappy and zstd decoders |
| `globset` | Globs |
| `hmac`, `iban_validate`, `sha2`, `zeroize` | Scrub's hashed tokens, key wiping and IBAN checks |
| `jiff`, `jiff-core`, `jiff-tzdb` | Timestamps, and the tz database zone names use |
| `prost`, `prost-reflect`, `base64` | Protobuf, [OTLP](formats.md)'s schema and base64 bytes |
| `psl` | The public suffix list |
| `quick-xml`, `encoding_rs` | XML reading, and UTF-16 and code page text to UTF-8 |
| `regex-syntax`, `regex-automata` | Parse patterns, and the linear-time regex engine |
| `rlibphonenumber` | Scrub's phone number check |
| `schemars` | JSON Schema for the parse config types |
| `semver` | Version numbers |
| `serde`, `serde_json`, `sonic-rs` | Config types and JSON |
| `thiserror` | Derives for the error types |
| `tokio` and its helper crates | The async framing helpers and `grippo::tokio` |
| `toml` | Scrub's rule config, and the TOML format |
| `tracing`, `metrics` | The log and counter facades |
| `url` | WHATWG URLs |
| `wide` | SIMD lanes for the JSON, CSV, HTTP and framing scans |
| `xxhash-rust` | Hashes a check's definition for its false-positive row |

</details>

On x86_64 and aarch64 `sonic-rs` looks up record fields, splits JSON arrays and finds where a broken NDJSON record breaks. Elsewhere grippo's path reader does the lookups and `serde_json` the rest. The `tokio` row covers `tokio-util`, `bytes`, `futures-core` and `futures-sink`. `zstd` is the C libzstd. `crates/grippo/Cargo.toml` names the feature behind each crate. None can be swapped by config.

## Deployment variants

- The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`.
- Each stock format, grok, scrub and XML is a separate feature, so a build holds what it uses.
- `grippo::grok!` compiles a pattern known at build time to Rust. It needs the `macros` and `grok` features, with `grippo-macros` beside `grippo`.
- The Python package built from `grippo-py` binds [these modules](python.md#modules).
- Speed depends on how the calling binary is built. See [the CPU flags and the profile-guided build](build-optimisation.md).
- grippo is sync, and every engine is built once and shared by threads. See [what to share and where to run it under a runtime](async.md).

## Design considerations

Security comes from linear engines. Every engine is linear in the input by default, and a decoder stops at 16 MiB of output unless `max_bytes` says otherwise. A backtracking pattern needs the `backtracking` feature and is switched on one pattern at a time, and key=value patterns refuse one. Native grok steps run on a work budget that grows with the line's length and the plan's size, and hand the record to the regex when it is spent. JSON nesting stops at 64, and XML rejects a `<!DOCTYPE>`. Only the `kernel` module has `unsafe`.

Reliability rests on tests that hold the native steps and the compiled stock formats to the regex's answer on every library definition that lowers, and scrub to gitleaks' test strings. A pattern of yours gets the same check at run time from `GrokBuilder::shadow`. A parser that fails midway leaves no partial fields.

For operations, `Grok::explain` says why a pattern stayed on the regex, `Grok::blocked` says what kept it from lowering, and with the `tracing` feature a parser build warns about one. With `metrics`, `grippo_parse_tier_total{parser, tier}` counts the records a grok parser settled on its field steps and the records the regex settled. A parser that holds a backtracking pattern labels the regex count `backtracking`.

For privacy, a scrub report counts by rule and never holds a value. For performance, see [the benchmarks](benchmarks.md).

## Why it's built this way

- grok and regex are how a pattern is written. Existing patterns port as they are, lookaround and backreferences with `backtracking`, and a list whose patterns all lower runs as native steps or compiled code.
- The regex stays as the exact fallback. Native steps must give the regex's answer, so a pattern doesn't change meaning when it lowers.
- Input is bytes, and output goes to a sink the caller holds, so the log parsers build no map per record and a format that doesn't need UTF-8 doesn't check for it. INI is an exception, because it reads its sections into maps first.
- A build can refuse a pattern by its [tier](strmatch.md#tiers). `GrokBuilder::strict` refuses a grok pattern that can't run on native steps, and `StrMatcherBuilder::min_tier` with `OnBelowMin::Reject` refuses a pattern below a tier. The default policy allows it.
- `cost::of` gives a primitive's nanoseconds, fixed and per byte, on a hit and on a miss. The table was measured on one x86_64 desktop, so on any other target `cost::of` gives `None`. Data moves the figures, so costs compare in 2x bands.
- `score::all` lists each scored job the build does, with its score out of 10 for how common, how much faster and how small it is. [scores.tsv](data/scores.tsv) holds the counts behind the marks and how to add a job.
- Scrub is off by default, because most parsing builds don't need it.

## Diagram map

- [L3 Components -- grippo](architecture.md)
  - [L4 Detail -- Module dependencies](#components)
  - [L4 Detail -- Regex engine callers](#how-data-flows)
  - [L4 Detail -- Chain parse](parse.md#the-driver)
  - [L4 Detail -- Hop fallback](parse.md#misses-and-bounds)
  - [L4 Detail -- Grok routes](grok.md)
  - [L4 Detail -- Grok match, one pattern](grok-matching.md#how-a-line-is-matched)
  - [L4 Detail -- Grok match, regex path](grok-matching.md#the-regex-path)
  - [L4 Detail -- Scrub layers](scrub.md#layers)
  - [L4 Detail -- Scrub secret rule](scrub.md#how-a-find-is-confirmed)
  - [L4 Detail -- Strmatch classification](strmatch.md#classification)
  - [L4 Detail -- Strmatch tier gate](strmatch.md#quality-gates-and-fall-through)
- [L3 Components -- How grippo's parts build on each other](../README.md#docs-and-help)

See [how grippo gets its speed](performance.md).
