# Parse driver

One `Parser` trait for every format, and a driver that runs a chain of them: `syslog > cef`. It is the entry point drawn in [the architecture diagram](architecture.md).

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::parse`, `grippo::format` | `parse` (default), and one `format-*` feature a stock format | `crates/grippo/src/sub/{parser,plan,formats}/` | `ParsePlan` |

Formats nest: syslog holds CEF, a container log line holds JSON. So one record passes through several parsers, each reading the body or a value the last one handed on.

## Start from a parser, not a pattern

A stock parser, or a `Parser` you write from [field scanners](field.md) and literal tests, is native code with a known cost. The [`Tier`](strmatch.md#tiers) it reports says what it runs on.

1. A stock format: name it in the chain (`syslog > cef`).
2. A format of yours: implement `Parser`, register it and name it. Give its `Signature` a literal if `auto` should find it.
3. A value inside a record: `field("name"):` or `each:` runs a parser over it.

Find what exists in [the feature flags](feature-flags.md).

Regex and grok are the porting shortcut, for when you have a pattern that works and want it running today. Grok [lowers](grok.md#what-lowers-to-native-steps) a pattern onto the same scanners where it can, and runs the linear regex engine where it can't. When you must use a regex, build it through `strmatch` or `Grok`, never `regex::Regex::new` on a hot path. Set `min_tier` or `strict` where a fall-through to the regex isn't acceptable.

## A parser

A parser implements this trait:

<!-- doctest: ignored, a signature listing of the trait, not a program -->
```rust,ignore
pub trait Parser: Send + Sync {
    fn name(&self) -> &str;
    fn tier(&self) -> Tier;
    fn signature(&self) -> &Signature;
    fn body_signature(&self) -> &Signature;        // default: signature, the test for a body detected with no hop naming it
    fn cost(&self) -> Option<crate::cost::Cost>;   // default: the table row `parser.<name>`
    fn is_stock(&self) -> bool;                    // default: false, true for a stock parser on the settings its estimate was counted on
    fn fp_estimate(&self) -> Option<crate::fp::FpEstimate>;  // default: the counted estimate for a stock parser, else None
    fn detectable(&self) -> bool;                  // default: the signature has a literal
    fn gated_by_signature(&self) -> bool;          // default: true, a chain naming it skips a span its signature rules out
    fn hands_on_body(&self) -> bool;               // default: true, it may return Body
    fn decodes(&self) -> bool;                     // default: false, it writes fields, not Decoded bytes
    fn escape_value(&self, input: &[u8], field: usize, at: Range<usize>, value: &[u8],
        out: &mut Vec<u8>) -> Option<Range<usize>>;  // default: the value as it is, for a write-back
    fn locate_all(&self, input: &[u8]) -> Option<Vec<Range<usize>>>;  // default: None, the write-back finds an owned value by its escaped form
    fn parse<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>)
    -> Result<Parsed, ParseError>;
}
```

`parse` returns `NoMatch`, `Done`, `Body { span, format }`, or `Decoded(bytes)` ([Decoding layers](#decoding-layers)). `span` is the next hop's input inside the same buffer, so the body isn't copied. `format` names the body's format when the envelope says, for a caller running the parser itself. The driver goes by the chain alone. A `ParseError` means the input was this parser's but broken.

A parser that never returns `Body` says so with `hands_on_body` returning `false`, as every stock parser does but `syslog`, `syslog_nopri`, `cri`, `http`, `headers`, `hec`, `beats` and the decoders. A [layer plan](record-layers.md#layers) then rejects a body hop after it, and so does a parse plan: `ndjson > cef` and `cef > kv` don't compile, as `PlanError::NoBody`. A decoder writes no field, so `base64 > each:ndjson` is `PlanError::NoFields`.

To write a parser, read [the contract, the field sink, field names and errors](parse-reference.md#the-contract).

## The driver

`ParsePlan::from_chain("syslog > cef", &resolver)` builds a plan once per source. `plan.parse(input, &mut sink)` runs one record, and `ParsePlan::compile(&config, &resolver)` takes the whole config.

- A chain that names every parser and ends on one that hands on no body runs no detection scan.
- One with `auto` takes its scan buffers from a pool the plan holds, so a thread allocates them once.
- To skip the pool's lookup, keep a `ScanScratch` from `plan.scratch()` per thread or task and call `plan.parse_with(input, &mut scratch, &mut sink)`. Do it when the lookup shows in a profile.
- `plan.batch()` holds a scratch of its own.

For threads and runtimes, read [the async guide](async.md). For the config keys, each format's settings and the counters, read [the reference](parse-reference.md#config).

`Resolve` turns a parser name and its settings into a parser. `format::Formats` builds each one from its settings ([Formats](parse-reference.md#formats)). `Parsers` holds ready-built parsers and rejects settings.

A chain names what to parse, outermost first. Those parsers run, and a last parser that hands on a body adds a detection hop ([Detection](#detection)).

| Chain | What runs |
| --- | --- |
| `syslog` | syslog, then its message, if a parser detects it |
| `syslog > cef` | syslog, then its message as CEF |
| `syslog > (cef, leef, kv)` | syslog, then the first of the three that takes the message |
| `syslog > auto` | syslog, then the parser the message's content names |
| `auto` | Detect the record, then its body, one level |
| `auto*` | Detect the record, then every body and value below it |
| `ndjson > field("event"):cef` | JSON, then the value it wrote as `event`, as CEF |
| `ndjson > each:(cef, leef)` | JSON, then each value one of the two takes |
| `ndjson > field("a", "b.c"):kv` | JSON, then values written as `a` or `b.c`, as key=value |
| `ndjson > field("*.payload"):xml` | JSON, then each value with a matching full name, as XML |

`->` reads the same as `>`. A bare `syslog` leaves a message that no detectable parser takes as a field. After `syslog > auto`, the parser detected for the message has its own body detected too.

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
  accTitle: L4 Detail -- Chain parse
  accDescr: The driver runs the chain's first hop on a record. A hop chooses a parser, by name or by detection, and runs it. Each body or value the next hop reads goes through that hop the same way. When nothing is left to read, the record is done.
  pick("<b>Choose parser</b>")
  run("<b>Parse input</b>")
  more{"<b>Next hop reads?</b>"}
  done(["<b>Record done</b>"])
  pick --> run
  run --> more
  more -->|"nothing"| done
  more -.->|"body or value"| pick
  class more decision
  class pick,run,done part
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

*Figure 1. L4 Detail -- Chain parse. The arrow back to the choice runs the next hop, once for each body or value.* Up: [L3 Components -- grippo](architecture.md).

## Hops and detection

A hop chooses its input and the parsers that read it:

- A hop with no selector reads the body the hop before handed on.
- `field("name"):` reads one value, by the name its parser wrote ([Field names](parse-reference.md#field-names)), and `each:` reads every value.
- `field("a", "b"):` reads every value written under either name. A name with `*` (any run of characters, dots too) or `?` (one character, not one byte) is a glob over the full name, so `field("*.payload"):` reads each `payload` however deep.
- `\*` and `\?` are a literal star and question mark, so `field("a\\*b")` reads the one field `a*b`. The chain text is a JSON string, which makes the backslash two.
- A list or a glob reads many values as `each:` does, so it can't be the first hop or take a `fallback`.
- Each parser that takes its input runs the rest of the chain on what it produced, so `each:` branches.

Name the parsers in the chain. Write `auto` only where the input's format isn't known: it costs a signature pass a record and can pick a parser you didn't mean.

## Detection

A body is detected by the parsers' signatures:

- A chain whose last parser hands on a body, as `syslog` does its message, detects that body as if the chain ended `> auto`, unless the chain is already `max_depth` hops long. A last `auto` hop counts: the parser it picks, or its fallback, has its body detected the same way.
- Only a format that opens with a marker of its own takes a body this way (`CEF:`, `{`, `<`), and syslog only with a `<PRI>`, since a month opens plain text too.
- Text that opens with no marker costs one table lookup.
- A body nothing takes, or one a parser errors on, is left as written and its message field stays.
- `detect_bodies: false` turns it off, and `candidates` limits what it detects.
- A value is detected only where a hop says so: `each`, `field` or `auto*`.
- `auto` tries the parsers whose signature fires: Specific before Generic, then priority, then registration order. A Specific signature names one source, such as one firewall product, and a Generic one is a catch-all, such as plain syslog. One with no literal in its signature, such as `kv`, is never detected. Name it.

## Decoding layers

A decoder writes no field and hands on the bytes it decoded, so `ndjson > field("payload"):base64 > gzip > ndjson` reads JSON held in gzip and base64. [Decoders](decoders.md) lists each one, its cap and the text decoders.

## Misses and bounds

The first hop, a body hop and a `field` hop have to parse their input. When none of the hop's parsers takes it, or the body or field isn't there, the hop's `fallback` applies:

- `raw` keeps what parsed above and reports the unparsed range.
- `reject` drops the record and everything it wrote.
- A parser name tries that parser once on the same input and goes on from it. The record ends `Fallback` or worse, so the caller knows the chain didn't match. Where that parser fails too, `outcome.error()` is the hop's own error, else the fallback's.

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
  accTitle: L4 Detail -- Hop fallback
  accDescr: A hop runs its parsers on its input. When one takes it, its fields are kept. When none does, the hop's fallback decides. Raw keeps what parsed above and reports the unparsed range, reject drops the record, and a parser name tries that parser once and marks the record Fallback.
  hop(["<b>Hop input</b>"])
  takes{"<b>A parser takes it?</b>"}
  kept(["<b>Fields kept</b>"])
  fallback{"<b>Fallback?</b>"}
  raw(["<b>Range reported</b>"])
  named("<b>Named parser</b><br/><span>tried once</span>")
  reject(["<b>Record dropped</b>"])
  hop --> takes
  takes -->|"yes"| kept
  takes -->|"no"| fallback
  fallback -->|"raw"| raw
  fallback -->|"a name"| named
  fallback -->|"reject"| reject
  class takes,fallback decision
  class reject error
  class hop,kept,raw,named part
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

*Figure 2. L4 Detail -- Hop fallback. A named fallback that misses too ends the record `Fallback` with its range unparsed.* Up: [L3 Components -- grippo](architecture.md).

An `each:` value, and every level below the first under `auto*`, is tried and left alone when nothing takes it. In a list, a later parser makes good an earlier one's error. A parser that fails has its fields rolled back. Depth, parser calls and bytes are [bounded](parse-reference.md#bounds) for each record.

`ParseOutcome` reports how the record ended:

- `status()` is `Parsed`, `Fallback`, `DepthLimit`, `Truncated` or `Rejected`, the later one when branches differ.
- `layers()` counts the parsers that took an input and kept their fields, decoders included, `rest()` is the unparsed range, and `error()` is the parser error behind the status.
- `outcome.missed()` is a record no parser took and `fallback: raw` left as written.
- `outcome.format()` is the stock name of the parser that took the first hop (`cef` however it was configured).
- `outcome.instance(&plan)` is the name the plan configured it under (`arcsight`), or `None` for a plan that didn't parse the record.

A router reads any of these after parsing, at no allocation.

`plan.parse_traced(input, &mut sink, &mut trace)` also fills a `Trace`: a step for each parser that ran and each hop that missed, with its input, its parent and what it came to.

## Framing

`framing` turns inputs into records before any hop runs. `plan.frame(input, &mut state, now, &mut frames)` appends the finished records, and `plan.parse` runs on each.

- `state` is a `framing::FrameState`, one per connection or partition, `FrameState::default()` to start.
- `now` is an `Instant` you read. The plan never reads a clock, so one read serves a batch and a test sets the time.

The `kind` key picks how inputs become records:

| `kind` | Needs | Reads |
| --- | --- | --- |
| `none` | - | Each input as one record, the default |
| `multi_line` | - | Joins a line to the record before it |
| `json_array` | `format-ndjson` | A JSON array, one record an element |
| `otlp_json` | `format-ndjson` | Each `logRecords` entry of an OTLP/JSON logs export |
| `auto` | `format-ndjson` | An OTLP/JSON export, or any other input as one record |
| `otlp_protobuf` | `format-otlp` | Each log record of an OTLP logs export in protobuf |
| `w3c` | - | A W3C extended log, as JSON objects for `ndjson` |
| `stream` | `framing` | A byte stream fed a read at a time |
| `container` | `framing` | The pieces of a container log line |
| `json_pointer` | `framing` | The records at a JSON Pointer in each document |

`plan.framing()` returns the `framing::FramingPlan` built from the key. Streams, container lines, JSON Pointer framing and a plan with no parse chain are in [the framing guide](framing.md). The line kinds and timeouts are in [the reference](parse-reference.md#framing-details).

See [the stock formats](formats.md) for what each parser reads.
