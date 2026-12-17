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
  accDescr: A caller passes bytes to grippo. The parse driver hands a record to a format parser or a grok parser, and both read values with the field scanners. Grok takes its signatures from strmatch, and scrub its keyword pass. Strmatch's last tier, grok's fallback and scrub's rules run on the regex engine, a crate outside grippo. Fields go to the caller's sink.
  app("<b>Caller</b>")
  subgraph grippo["grippo"]
    direction LR
    parse[["<b>Parse driver</b>"]]
    scrub[["<b>Scrub</b>"]]
    xml("<b>XML</b>")
    format("<b>Formats</b>")
    grok[["<b>Grok</b>"]]
    field("<b>Field scanners</b>")
    strmatch[["<b>Strmatch</b>"]]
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

*Figure 1. L3 Components -- grippo. Caller and Sink belong to the application, and the regex engine is the regex-automata crate.* Up: top of grippo-rs. Down: [L4 Detail -- Where a pattern runs](grok.md#what-lowers-to-native-steps), [L4 Detail -- Module dependencies](#components), [L4 Detail -- Regex engine callers](#how-data-flows), [L4 Detail -- Chain parse](parse.md#the-driver), [L4 Detail -- Hop fallback](parse.md#misses-and-bounds), [L4 Detail -- Grok routes](grok.md), [L4 Detail -- Grok match, one pattern](grok.md#how-a-line-is-matched), [L4 Detail -- Grok match, regex path](grok.md#the-regex-path), [L4 Detail -- Scrub layers](scrub.md#layers), [L4 Detail -- Scrub secret rule](scrub.md#how-a-find-is-confirmed), [L4 Detail -- Strmatch classification](strmatch.md#classification), [L4 Detail -- Strmatch tier gate](strmatch.md#quality-gates-and-fall-through).

Field scanners and Strmatch are the primitives, and everything above them is built from the two and the regex engine. One use isn't drawn: every parser's signature is a `Signature`, which `grippo::strmatch` re-exports from the signature module. Formats and the Parse driver read it from that module, and Formats uses Strmatch only with the `format-kv-patterns` feature. The `patterns` arrow is three separate callers, drawn in Figure 2.

## How data flows

1. The caller hands a record's bytes to the Parse driver, text to Scrub, or a document to XML.
2. The Parse driver picks a parser for the record: the one the source's chain names, or, where the chain says `auto`, the candidates with a signature that fires.
3. A Formats parser or a Grok parser reads the record and writes fields to the Sink. One that reads an envelope returns the body's span, and the driver runs the chain's next hop on it, or on a value the parser wrote. A decoder returns the bytes it decoded, and the next hop reads those.
4. Formats and Grok read typed values with the Field scanners. A Grok pattern that doesn't lower, or a line its native steps can't settle, goes to the regex engine. Grok calls regex-automata itself, and takes only its signatures from Strmatch.
5. Scrub picks its rules with one Strmatch signature pass, runs each rule's regex on regex-automata, and returns a masked copy and a report by rule.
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
  accDescr: Three parts of grippo call the regex engine, each directly. Strmatch runs a pattern no cheaper tier can take, grok runs a pattern or line its native steps can't settle, and scrub runs its rules and PII patterns.
  strmatch("<b>Strmatch</b><br/><span>Regex tier</span>")
  grok("<b>Grok</b><br/><span>exact fallback</span>")
  scrub("<b>Scrub</b><br/><span>rules and PII checks</span>")
  regex("<b>Regex engine</b><br/><span>regex-automata</span>")
  strmatch -->|"last tier"| regex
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

Formats nest, so one record can pass through several parsers, each reading the body or a value the last one handed on. [parse.md](parse.md#the-driver) draws that loop.

## Components

| Part | Role | Page |
| --- | --- | --- |
| Parse driver | Runs a source's chain of parsers and decoders, and frames records | [parse.md](parse.md) |
| Formats | Stock parsers: syslog, CEF, LEEF, NDJSON, GELF, Splunk HEC, Beats, XML, CSV, key=value and logfmt, dissect, CRI, access logs, URIs, query strings, Prometheus text, AWS logs, and config and binary formats (INI, YAML, TOML, HTTP, MessagePack, protobuf, OTLP) | [formats.md](formats.md) |
| Grok | Expands a grok pattern and runs it as native steps or compiled code, with regex-automata as the exact fallback. Its signatures are Strmatch's | [grok.md](grok.md) |
| Scrub | Masks secrets, credential fields and personal data, and reports by rule and kind | [scrub.md](scrub.md) |
| XML | Turns XML documents into JSON records | [xml.md](xml.md) |
| Field scanners | Typed scanners, each exact to its grok regex (`field`), and timestamps to instants (`time`) | [field.md](field.md) |
| Strmatch | Regexes on byte, literal and literal-set engines, with regex-automata as the fallback, and signature sets | [strmatch.md](strmatch.md) |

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
  accDescr: The format and decode modules build on parse, and grok builds on parse and on field, which also holds time. Scrub, expr and ua build on strmatch. Parse and strmatch both build on signature, and strmatch's last tier runs the regex engine. Each box names the feature that gates it.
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
  strmatch -->|"last tier"| regex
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

*Figure 3. L4 Detail -- Module dependencies. Signature is its own module, which `grippo::strmatch` re-exports. Grok's fallback and scrub's rules call the regex engine directly, not through strmatch. Xml builds on charset, and json and domain build on no other module.* Up: [L3 Components -- grippo](architecture.md).

## Modules

grippo publishes as one crate, `grippo`, with `grippo-macros` beside it for the macros. The code sits in private modules under `crates/grippo/src/sub/`, and the crate root re-exports their public items by name. Those root paths are the contract, so an item can move between modules with no consumer edit.

| Module | What lives there | Features that build it | Modules it uses |
| --- | --- | --- | --- |
| `kernel` | SIMD byte-class runs, the base64 and hex decode steps, scans for quoted strings and words, digit, float and lowercase reads, JSON string writing, and a pool of reusable values | `field`, `json`, `record`, `strmatch` or `xml` | core |
| `core` | Tier, regex dialect, number readings, field paths, the cost table, `Hint`, `Miss`, `ErrorClass` and `Classify` | always | kernel |
| `signature` | Literal signatures and signature sets, the pre-filter with no regex engine | `strmatch` | core, strmatch |
| `strmatch` | Regex, glob and replace on the cheapest engine that agrees | `strmatch` | core, kernel, signature |
| `text` | Charsets, conversions, HTML text, URIs, domains, Windows command lines | `charset`, `convert`, `domain`, `html`, `uri` or `windows` | core |
| `field` | Field scanners and timestamps | `field`, `format-cri` or `format-syslog` | core, kernel, tzdb |
| `tzdb` | The tz database jiff bundles, so a zone name reads the same on every host | `time` or `expr-cel` | none |
| `ua` | User agents, operating systems and devices | `ua` | core, kernel, strmatch |
| `json` | Raw JSON: depth guard, many paths in one pass, key edits, literal index | `json`, `record`, `framing` or `format-ndjson` | core, kernel |
| `xml` | XML to JSON records, many paths in one pass | `xml` | core, text |
| `parser` | The `Parser` trait, field sinks, results, errors, `Resolve` | `parse` | core, kernel, signature |
| `framing` | One input to many records and back, sync and tokio helpers, the OTLP descriptor pool | `parse` | core, json, parser, strmatch |
| `plan` | `ParsePlan`: chains, config, detection, capture, trace | `parse` | core, framing, kernel, parser, signature, strmatch |
| `grok_patterns` | The common grok pattern definitions, as text. Their upstream licence is in `crates/grippo/LICENSES/` | `grok` | none |
| `grok` | Grok lowered to native steps, the stock library, compose | `grok` | core, field, grok_patterns, kernel, parser, strmatch |
| `formats` | The stock format parsers and decoders | `parse` | core, field, framing, json, kernel, parser, signature, strmatch, text, xml |
| `registry` | Which formats a build has, and `FeatureOff` for one it left out | `parse` | formats, grok, parser |
| `record` | A record read by field path: JSON, a line, parser fields, XML, layers | `record` | core, json, kernel, parser, plan, xml |
| `expr` | CEL lowered to grippo's checks | `expr` | core, json, kernel, record, strmatch, tzdb |
| `scrub` | Secret, credential and PII redaction | `scrub` | core, kernel, parser, record, strmatch, text |

The crate root holds each module's exports listed by name, the `parse`, `framing` and `format` facades, `__private` for the macros, and the tests that read many modules (`up_tests`). A hook one module calls in another is `#[doc(hidden)] pub`, outside the contract.

| Crate | What it is |
| --- | --- |
| `grippo` | The library. Published |
| `grippo-macros` | `pattern!`, `glob!`, `grok!`. Published, and depends on `grippo` with `grok` and `glob` |
| `grippo-testkit` | The corpus and Windows lab helpers, a dev-dependency alone. Never published |
| `grippo-bench` | The W benches, run under Gungraun. Never published |
| `grippo-py` | The Python binding, built by maturin outside the cargo workspace. Published to PyPI as `grippo` |

### Why one crate

I'd love grippo to ship as crates within a crate: each part its own crate published as the one grippo on crates.io but cargo can't do that yet. Nested crate packages are open at rust-lang/rfcs#3452 but that's parked until package namespaces land. So I've got the parts live as modules under src/sub/ - each behind its own features and grippo-macros is the one extra crate because a proc macro has to be its own. When cargo gets nested packages, I'll split them back out.

### Invariants

The compiler doesn't check the module rules below, so a review does.

- `core` and `kernel` use only each other (`core::escape` reads the kernel's JSON string steps, and `kernel::lower` reads `core::path`), and `text` uses `core` alone.
- Only `registry` and the crate root use `formats`.
- `formats` uses `strmatch` only with `format-kv-patterns`, and never uses `grok`: a format's signature needs no regex engine.
- `parser` uses `core`, `kernel` and `signature` alone, so a parser written outside grippo pulls no engine.
- `grippo` never depends on `grippo-macros`. With the `macros` feature its `pattern!`, `glob!` and `grok!` forward to `grippo-macros`, which the caller adds beside `grippo`.
- `grippo-testkit` is never a normal dependency and is never published.

The code holds four more:

- Every public error type implements `Classify`, in the module that defines it.
- Only `kernel` has `unsafe`, in eight files: `kernel.rs`, `kernel/base64.rs`, `kernel/float.rs`, `kernel/hex.rs`, `kernel/json.rs`, `kernel/lower.rs`, `kernel/pool.rs` and `kernel/quoted.rs`. The crate root is `#![deny(unsafe_code)]`, every other module is `#![forbid(unsafe_code)]`, and `grippo-macros` takes the workspace's `unsafe_code = "deny"` lint.
- The code the macros write names `::grippo::__private` alone. The crate root defines `__private`, and re-exports into it from the grok module's own `__private`, `strmatch` and `field`.
- The crate root re-exports items by name, never `*`.

### Build graph

grippo compiles as one unit, and a build that leaves out `grok` drops the generated `stock.rs`. `grippo-macros` is a proc-macro crate, so a crate that adds it compiles `grippo` a second time for the host, with `grok` and `glob`.

## External dependencies

Every dependency except memchr, serde, thiserror and xxhash-rust is an optional crate behind a feature. None is a service: grippo opens no network connection, has no TLS and pulls in an async runtime only with `tokio`.

| Crates | What they do here |
| --- | --- |
| regex-syntax, regex-automata | Parse a pattern, and run the linear-time regex engine for Strmatch's last tier, Grok's fallback and Scrub's rules |
| aho-corasick, memchr | Literal-set and byte scans |
| ahash, hashbrown | The hash maps of parse, record, XML and JSON paths |
| serde, serde_json, sonic-rs | Config types and JSON. sonic-rs reads NDJSON on x86_64 and aarch64, serde_json on every other target |
| jiff, jiff-core, jiff-tzdb | Timestamps to instants, and the tz database zone names resolve through |
| cel, stacker | The CEL fallback with `expr-cel`, and the stack growth its parser needs |
| fancy-regex | The opt-in backtracking engine |
| quick-xml, encoding_rs | XML reading, and UTF-16 and code page text read to UTF-8 with `charset` and `decode-text` |
| toml | Scrub's rule config, and the TOML format with `format-toml` |
| hmac, sha2, zeroize, iban_validate | Scrub's hashed tokens, wiping the hash key, and IBAN checks |
| configparser, noyalib, httparse, rmp, rmpv | The INI, YAML, HTTP and MessagePack formats |
| prost, prost-reflect, base64 | The protobuf format, OTLP's schema, and bytes fields written as base64 |
| flate2, zstd, snap | The gzip and zlib, zstd and snappy decoders. zstd is the C libzstd |
| rlibphonenumber | Scrub's phone number check, with `scrub-phone` |
| unicode-security | Scrub's match of a credential name through its confusable skeleton |
| url | WHATWG URLs, with `uri-whatwg` |
| globset | Globs, with `glob` |
| psl | The public suffix list, with `domain` |
| wide | The JSON nesting check, with `json` |
| tokio, tokio-util, bytes, futures-core, futures-sink | The async framing helpers and `grippo::tokio`, with `tokio` |
| tracing, metrics | The log and counter facades, with `tracing` and `metrics` |
| schemars | JSON Schema for the parse config types, with `schemars` |

None can be swapped by config. [feature-flags.md](feature-flags.md) lists what each feature pulls in, and `Cargo.toml` has the versions.

## Deployment variants

- The default features are `strmatch` and `parse`, and they build for `wasm32-wasip2`.
- Each stock format, grok, scrub and XML is a separate feature, so a build holds what it uses.
- A pattern known at build time can move from run time to compile time with `grippo_macros::grok!`.
- The Python package built from `grippo-py` wraps Scrub, the field scanners and literal sets, strmatch's `StrMatcher` and expr's `Program`, `ValueProgram` and `ProgramSet`.
- Speed depends on how the calling binary is built. [build-optimisation.md](build-optimisation.md) has the CPU flags and the profile-guided build.
- grippo is sync, and every engine is built once and shared by threads. [async.md](async.md) has what to share and where to run it under a runtime.

## Design

### Considerations

- Security: every engine is linear in the input by default, and a decoder stops at 16 MiB of output unless `max_bytes` says otherwise. A backtracking pattern opts in one at a time behind `backtracking`. Native steps stop at 64 work units per input byte, a step costing 16, and hand the record to the regex. JSON nesting stops at 64, and XML rejects a `<!DOCTYPE>`.
- Reliability: tests hold the native steps and the compiled stock formats to the regex's answer on every library definition that lowers, and Scrub to gitleaks' test strings. A pattern of yours gets the same check at run time from `GrokBuilder::shadow`. A parser that fails midway leaves no partial fields.
- Operations: `grippo_parse_tier_total{parser, tier}` counts what ran. `Grok::explain` and `Grok::blocked` say why a pattern stayed on the regex, and with the `tracing` feature a parser build warns about one.
- Privacy: a scrub report counts by rule and never holds a value.
- Performance: [benchmarks.md](benchmarks.md) has every bench and the decision it drove.

### Why it's built this way

- Grok and regex are how a pattern is written. Existing patterns port as they are, lookaround and backreferences with `backtracking`, and those that lower run as native steps or compiled code.
- The regex stays as the exact fallback. Native steps must give the regex's answer, so a pattern doesn't change meaning when it lowers.
- Input is bytes, and output goes to a sink the caller holds. No map is built per record, and a format that doesn't need UTF-8 doesn't check for it.
- A tier is the worst case a hostile line can force. `GrokBuilder::strict` and `StrMatcherBuilder::min_tier` let a build reject a pattern that would run on the regex.
- `cost::of` gives a primitive's ns, fixed and per byte, on a hit and on a miss, from `crates/grippo/benches/costs.rs` on one x86_64 desktop (28 Nov 2026, PGO and BOLT). Every target reads that one table. Data moves the figures, so costs compare in 2x bands.
- Scrub is off by default, because most parsing builds don't need it.

## Diagram map

- [L3 Components -- grippo](architecture.md)
  - [L4 Detail -- Where a pattern runs](grok.md#what-lowers-to-native-steps)
  - [L4 Detail -- Module dependencies](#components)
  - [L4 Detail -- Regex engine callers](#how-data-flows)
  - [L4 Detail -- Chain parse](parse.md#the-driver)
  - [L4 Detail -- Hop fallback](parse.md#misses-and-bounds)
  - [L4 Detail -- Grok routes](grok.md)
  - [L4 Detail -- Grok match, one pattern](grok.md#how-a-line-is-matched)
  - [L4 Detail -- Grok match, regex path](grok.md#the-regex-path)
  - [L4 Detail -- Scrub layers](scrub.md#layers)
  - [L4 Detail -- Scrub secret rule](scrub.md#how-a-find-is-confirmed)
  - [L4 Detail -- Strmatch classification](strmatch.md#classification)
  - [L4 Detail -- Strmatch tier gate](strmatch.md#quality-gates-and-fall-through)
- [L3 Components -- How grippo's parts build on each other](../README.md#docs-help-and-licence)

## What's next

- [feature-flags.md](feature-flags.md) for what each feature pulls in.
- [parse.md](parse.md), [grok.md](grok.md) and [scrub.md](scrub.md) for each part.
- [performance.md](performance.md) for how grippo gets its speed, and [benchmarks.md](benchmarks.md) for every bench and its numbers.
- The `## Context` section of [CONTRIBUTING.md](../CONTRIBUTING.md) for how to work in the repo.
