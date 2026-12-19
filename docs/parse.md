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

Reach for a stock parser or a field scanner before writing a pattern. Find what exists in [the feature flags](feature-flags.md).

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

A parser that never returns `Body` says so with `hands_on_body` returning `false`, as every stock parser does but `syslog`, `syslog_nopri`, `cri`, `http`, `headers`, `hec`, `beats` and the decoders. A [layer plan](record.md#layers) then rejects a body hop after it, and so does a parse plan: `ndjson > cef` and `cef > kv` don't compile, as `PlanError::NoBody`. A decoder writes no field, so `base64 > each:ndjson` is `PlanError::NoFields`.

A signature with no literal can't be detected, so such a parser is always named.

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

`Fields::value_at` reads any value as a borrow of the `Fields`. `Fields::lent_at` says whether the parser lent it rather than making it, which stays true after `Fields::into_owned` copies it. `Fields::write_to` passes native numbers to `number`, passes values still stored as borrows to `field`, and sends other values to `field_copy`. `PrefixStack` does the prefix bookkeeping for a sink of yours, names as [Field names](#field-names) gives them included. `value.number()` reads a number's text as a typed value ([how numbers read](formats.md#numbers)).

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

`ndjson`, `gelf`, `xml`, `kv`, `csv`, `cef`, `leef`, `w3c` and syslog's structured data names quote their keys. Grok reads `[a][b]` references and named groups the same way, so `[a][b]` is `a.b` and `[a.b][c]` is `["a.b"].c`. A sink that joins prefixes itself drops the `.` before a part that opens with `["`, as `PrefixStack` does.

The readers take the same names: `record::Fields`, a hop's `field("...")`, scrub's `except_fields`, and `xml`'s `single` and `carry`. `field('a["b"]')` and `field("a.b")` name the same field. `grippo::path::keys` gives a name's keys decoded, for a flat writer: `["say \"hi\""]` is the one key `say "hi"`, `["a.b"]` is `a.b`, and `a.b` is `a` then `b`.

## Errors

Every grippo error implements `Classify`. `error.class()` gives its `ErrorClass` with no match on the crate's own variants: `malformed`, `missing`, `limit`, `type`, `range`, `refused`, `state` or `external`, the same words in every crate. A third-party error sits behind `source()`, boxed, so a dependency's next major isn't a change to grippo's types.

A parser of yours returns `ParseError::Malformed`, `ParseError::Incomplete` for a record whose input ends before it closes, or `ParseError::Limit` where they fit, and `ParseError::Other { class, source }` for any other failure.

The `ndjson` and `gelf` parsers give one answer for a record that fails, the first that holds:

| Order | The record | `ndjson` | `gelf` |
| --- | --- | --- | --- |
| 1 | The walk passes the nesting bound or the name budget | `Limit` | `Limit` |
| 2 | A container past the bound, read by brackets and quotes | `Limit` | `Limit` |
| 3 | A root object that never closes | `Incomplete` | no match |
| 4 | Anything else the walk refuses | `Malformed` at the byte it stopped | no match |

`plan.frame` returns a `framing::FrameError`. `Malformed { offset, reason }` is for input that doesn't fit the framing (class `malformed`), and `TooLong { len, max }` for a record over `max_bytes` (class `limit`). `ParseError::Frame` holds one, and `?` converts it.

## The driver

`ParsePlan::from_chain("syslog > cef", &resolver)` builds a plan once per source. `plan.parse(input, &mut sink)` runs one record, and `ParsePlan::compile(&config, &resolver)` takes the whole config.

- A chain that names every parser and ends on one that hands on no body runs no detection scan.
- One with `auto` takes its scan buffers from a pool the plan holds, so a thread allocates them once.
- To skip the pool's lookup, keep a `ScanScratch` from `plan.scratch()` per thread or task and call `plan.parse_with(input, &mut scratch, &mut sink)`. Do it when the lookup shows in a profile.
- `plan.batch()` holds a scratch of its own.
- Framing keeps its state apart, in a `framing::FrameState` per connection or partition ([Framing](#framing)).

For threads and runtimes, read [the async guide](async.md).

`Resolve` turns a parser name and its settings into a parser. `format::Formats` builds each one from its settings ([Formats](#formats)). `Parsers` holds ready-built parsers and rejects settings.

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
  accDescr: The driver runs the chain's first hop on a record. A hop chooses a parser, by name or by detection, and runs it. Each body or value the next hop reads goes through that hop the same way. When nothing is left to read, the fields are written.
  pick("<b>Choose parser</b>")
  run("<b>Parse input</b>")
  more{"<b>Next hop reads?</b>"}
  done(["<b>Fields written</b>"])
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

*Figure 1. L4 Detail -- Chain parse. The arrow back to the choice runs the next hop, once for a body and once a value.* Up: [L3 Components -- grippo](architecture.md).

## Hops and detection

A hop chooses its input and the parsers that read it:

- A hop with no selector reads the body the hop before handed on.
- `field("name"):` reads one value, by the name its parser wrote ([Field names](#field-names)), and `each:` reads every value.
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

## Detection cost

Detection costs little, and a transport that knows its format avoids it by naming the parser:

- Detection costs little over a named chain on a hit, and little on a line none takes ([the detection figures](benchmarks.md#detecting-a-format)).
- NDJSON pays most. Every JSON line opens with `{`, so it passes GELF's anchor, and GELF's `"short_message"` is then searched for across the whole line.
- A `candidates` list without `gelf` skips that scan, but then GELF is never detected and a JSON line goes to the next candidate that takes it. That suits a stream known to carry plain JSON.
- A transport that knows its format should name it. One that doesn't loses little to `auto`.

## How a chain parses

A chain parses every record by these rules:

- A record parses the same way every time. Nothing is remembered between records.
- `auto*` ends its chain. It skips the field a parser writes as a copy of its body, so a body isn't parsed twice.
- The first hop writes plain names. Every other parser writes under its name and a dot (`cef.act`), and `prefix` sets either.
- A value its parser had to unescape is parsed where it sits, and the fields below it are copied out once.
- A named parser's signature runs first unless the cost table says the parser rejects a line more cheaply. The table is the `x86_64` one, so off `x86_64` every signature runs first. `gelf`, `hec` and `beats` never run a signature ahead of themselves, on any architecture.

## Decoding layers

A decoder is a parser that writes no field and hands on bytes it decoded: base64 text, hex, or a compressed stream. It reads like any other hop.

These chains decode:

| Chain | What runs |
| --- | --- |
| `ndjson > field("payload"):base64 > gzip > ndjson` | JSON, then `payload` as base64, then gzip, then JSON |
| `ndjson > field("blob"):hex > ndjson` | JSON, then `blob`'s hex digits as JSON |
| `auto*` | Detects gzip, zstd and framed snappy, then their output |

`decode::Decoder` is the parser, built from a `decode::Codec`. Each codec sits behind its own feature, off by default ([the decoding features](feature-flags.md)), and `Formats::stock()` registers the ones a build has:

| Name | Reads | Found by `auto` |
| --- | --- | --- |
| `base64`, `base64url` | RFC 4648 base64, standard or URL alphabet | no |
| `hex` | Hex digits, either case, two to a byte | no |
| `gzip` | RFC 1952 | yes |
| `zlib` | RFC 1950 | no: its two-byte header can be plain text (`x^`) |
| `zstd` | RFC 8878 frames, back to back | yes |
| `snappy`, `snappy_raw` | The snappy framing format, or one raw block | `snappy` only |

`gzip` decodes members back to back as one. `base64` and `base64url` take padding as optional and refuse bits left over in the last symbol.

base64 refuses whitespace. `Codec::Base64 { skip_whitespace: true, .. }` reads line-wrapped text, registered under a name of its own: `Decoder::new(codec).named("base64:wrapped")`, or settings `base64:wrapped: { skip_whitespace: true }`. It reads a byte at a time, where text with no whitespace goes a vector at a time.

- Every decoder stops at its cap, `parse::DECODE_MAX_BYTES` (16 MiB) unless built `with_max_bytes(n)` or given `max_bytes` in its settings.
- A stream that decodes past the cap is `ParseError::Limit` and the hop falls back. Nothing is held past the cap: zstd's window is bounded by it too, and a raw snappy block's stated length is checked before any room is taken.
- Fields below a decode can't borrow from the record, so each is copied out once, as a value its parser had to unescape is.
- Decoded bytes add to both budgets, the chain's and the one body detection holds ([Bounds](#bounds)), 8 x the levels left x their length. So a payload that decodes to many times the line doesn't end the record `Truncated`. Inside a detection they add to the detection budget alone. The cap bounds it.
- A decode hop counts against `max_depth` (4) like any other: `ndjson > field("payload"):base64 > gzip > ndjson` uses all four.
- `ParseOutcome::rest()` is `None` for a miss inside decoded bytes, which are no range of the record.
- In a layered record a decoder adds no key, so `payload.user` reads the decoded JSON's `user` ([layers](record.md#layers)). Writing back through a decoder is `Malformed`, because it would need the bytes encoded again.

base64 and hex are grippo's own, after Mula and Lemire's AVX2 base64 decoder (the one simdutf ships). They run SSSE3 and AVX2 on x86_64, picked at run time, NEON on aarch64, and a table loop on every other CPU. gzip and zlib run on flate2 with the zlib-rs backend, zstd on the C libzstd, and snappy on snap.

## Text decoders

Text in UTF-16 or a legacy code page reads as UTF-8 through `decode::Codec::Text(Charset)`. The control characters rsyslog escaped come back through `Codec::Rsyslog`. `auto` finds neither.

| Name | Reads |
| --- | --- |
| `utf8`, `utf16le`, `utf16be` | The charset, written as UTF-8 |
| `charset:windows-1252`, `charset:<label>` | A WHATWG code page, by its lower-case name |
| `rsyslog` | A prefix and three octal digits back to a byte |

- A byte order mark that names the charset is dropped, and `rsyslog` reads `#011` as a tab.
- A bad byte reads as U+FFFD and the text around it still decodes, so a lone UTF-16 surrogate can't hide what follows it from a scrubber.
- `charset::Charset::for_label` finds a charset by its WHATWG label.
- `charset::Transcoder` reads a stream a chunk at a time, holding half a character across reads. `charset::OnMalformed::Reject` stops at the first bad sequence and names where it starts.
- rsyslog writes a prefix and three octal digits for each byte below 0x20, `#` unless `parser.controlCharacterEscapePrefix` says otherwise. `Escaped::ControlsAndHigh` also reads the bytes from 0x80 that `escape8BitCharactersOnReceive` writes: `#303#251` is an e acute.
- Any other `#` and digits stay as written, and so does the C-style form (`\t`, `\x1b`). A literal `#011` in the original text reads as a tab, because rsyslog doesn't escape its own prefix.
- A PowerShell `-EncodedCommand` is `base64 > utf16le`, and [scrub reads the script](scrub.md#encoded-command-lines).

## Misses and bounds

The first hop, a body hop and a `field` hop have to parse their input. When none of the hop's parsers takes it, or the body or field isn't there, the hop's `fallback` applies:

- `raw` keeps what parsed above and reports the unparsed range.
- `reject` drops the record and everything it wrote.
- A parser name tries that parser once on the same input. The record then ends `Fallback`, so the caller knows the chain didn't match.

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
  accDescr: A hop runs its parsers on its input. When one takes it, its fields are kept. When none does, the hop's fallback decides. Raw keeps what parsed above and reports the unparsed range, reject drops the record, and a parser name tries that parser once and ends the record as Fallback.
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

An `each:` value, and every level below the first under `auto*`, is tried and left alone when nothing takes it. In a list, a later parser makes good an earlier one's error. A parser that fails has its fields rolled back.

`ParseOutcome` reports how the record ended:

- `status()` is `Parsed`, `Fallback`, `DepthLimit`, `Truncated` or `Rejected`, the later one when branches differ.
- `layers()` counts the parsers that took an input and kept their fields, decoders included, `rest()` is the unparsed range, and `error()` is the parser error behind the status.
- `outcome.missed()` is a record no parser took and `fallback: raw` left as written.
- `outcome.format()` is the stock name of the parser that took the first hop (`cef` however it was configured).
- `outcome.instance(&plan)` is the name the plan configured it under (`arcsight`), or `None` for a plan that didn't parse the record.

A router reads any of these after parsing, at no allocation.

`plan.parse_traced(input, &mut sink, &mut trace)` also fills a `Trace`: a step for each parser that ran and each hop that missed, with its input, its parent and what it came to.

## Bounds

A record's work is bounded three ways:

- `max_depth` (4) is the most parsers on one branch, from 1 to 64. A longer chain doesn't compile. `auto*` that gets there with something still detectable ends `DepthLimit`.
- `max_invocations` (256) is the most parser calls a record takes, from 1 to 65,536. A parser a chain names counts when it misses. An `auto` candidate that takes nothing is given back, and its input stays charged to the byte budget.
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

Each format's settings are a serde type in its module of `grippo::format`, `grippo::grok` or `grippo::decode`, with `from_config` or a constructor that takes it. Every one has `Default`, refuses a key it doesn't know, and derives a JSON Schema under `schemars`.

| Format names | Settings | Keys |
| --- | --- | --- |
| `syslog`, `syslog_nopri` | `syslog::SyslogConfig` | `levels`, `cisco` |
| `ndjson` | `ndjson::NdjsonConfig` | `arrays`, `objects`, `nulls` |
| `kv` | `kv::KvConfig` | [the key=value settings](formats.md#keyvalue-lines) |
| `csv` | `csv::CsvConfig` | [the CSV options](formats.md#csv-options) |
| `dissect` | `dissect::DissectConfig` | `pattern`, `append_separator`, `trim_line_end` |
| `xml` | `xml::XmlParserConfig` | `keyed` ([XML documents](formats.md#xml-documents)) |
| `grok` | `grok::GrokConfig` | `patterns`, `library`, `dialect` and the keys below |
| `gelf` | `gelf::GelfConfig` | `allow_missing_host` |
| `hec` | `hec::HecConfig` | `lenient` |
| `ini`, `properties`, `dotenv` | `ini::IniConfig` | - |
| `http`, `headers` | `http::HttpConfig` | `incomplete_body` |
| `aws_alb`, `aws_nlb`, `aws_elb`, `aws_s3`, `aws_vpc_flow` | `cloud::CloudLogConfig` | `format` |
| `protobuf`, `otlp` | `protobuf::ProtobufConfig` | `message`, `descriptors` |
| every decoder | `decode::DecoderConfig` | `max_bytes` and the keys below |

- `syslog` takes `levels`, `numbers` or `names`. `cisco` reads [Cisco's header forms](formats.md#cisco-headers) and is off by default. A `%FAC-SEV-MNEMONIC` code isn't a tag, as RFC 3164 4.1.3 has a TAG alphanumeric, so it stays in the message. The name `syslog_nopri` sets `pri_optional`, and `syslog` refuses it.
- `ndjson` takes `arrays` as `each`, `json` or `json_compact`, `objects` as `flatten`, `json` or `json_compact`, and `nulls` as `skip` or `keep`.
- `dissect` needs `pattern`. `trim_line_end` is true by default, and false matches the input as given.
- `grok` needs `patterns` and also takes `strict`, `validate`, `span` and `drop_empty`.
- `ini`, `properties` and `dotenv` take no keys, because the name picks the syntax. `http` and `headers` take `incomplete_body`, which hands on a body shorter than its `Content-Length`. The name picks what it reads.
- `aws_vpc_flow` alone takes `format`, the flow log's `${field}` format string.
- `protobuf` and `otlp` need `message`. `descriptors` is for `protobuf` alone, the `FileDescriptorSet` in base64.
- `skip_whitespace` is for `base64` and `base64url`. `charset` is for `charset`, its label, else the instance's, so `charset:latin1` reads Latin-1. `prefix` and `escaped` are for `rsyslog`.

The name picks the variant where one type covers several. A key for another variant is refused when it is set: `pri_optional: true` on `syslog`, or `descriptors` on `otlp`. `headers` accepts `incomplete_body` and ignores it. `logfmt` is `kv` with a preset. Register `Kv::logfmt()` and name it, or set `kv` to `KvConfig::logfmt()`. `cef`, `leef` and `cri` take no settings. `gelf::GelfConfig` has `allow_missing_host`, which reads a message whose `host` is missing, empty or not a string. `hec::HecConfig` has `lenient`, which takes any object with an `event` as HEC and reads past a key outside the envelope. `w3c::W3cConfig` sets the names a `w3c::W3c` reader starts from. That reader keeps a file's `#Fields:` line between records, so it is no parser and no format builds it.

## Framing

`framing` turns inputs into records before any hop runs. `plan.frame(input, &mut state, now, &mut frames)` appends the finished records, and `plan.parse` runs on each.

- `state` is a `framing::FrameState`, one per connection or partition, `FrameState::default()` to start.
- `now` is an `Instant` you read. The plan never reads a clock, so one read serves a batch and a test sets the time.
- The plan builds a `framing::FramingPlan` from the key, and `plan.framing()` returns it.
- A consumer with no parse chain builds one with `FramingPlan::new(config)` and calls the same three methods ([the framing page](framing.md)).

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

Streams, container lines and JSON Pointer framing are in [the framing guide](framing.md).

## Framing details

- `none` takes `trim_cr: true`, which drops the `\r`s that end a record, for a reader that splits at `\n` and leaves them, so `a=1\r` is `a=1`. Off, a parser sees the `\r`, and GREEDYDATA and a regex `.` keep it.
- `multi_line` joins a line to the record before it when the line starts with a continuation prefix (a space, a tab or `Caused by:` by default, even when the line matches `start`), or when it doesn't match the `start` regex.
  - `continuation: []` turns the prefixes off, so only `start` decides.
  - It stops at `max_lines` (500) or `max_bytes` (1 MiB). A line longer than `max_bytes` is a record alone.
- `otlp_json` gives each record its `resource` and `scope` as the frame's `context`, and their `schemaUrl`s as `resource_schema_url` and `scope_schema_url`, plain text. The spec's ids are case-insensitive hex, so a record's `traceId` and `spanId` are written lower case, as `otlp_protobuf` writes them.
- `auto` frames an input whose first key is `resourceLogs` as `otlp_json`. Any other input is one record, so one transport can take [OTLP](formats.md#otlp-protobuf)/JSON exports beside single records for `auto` to parse.
  - Each record keeps OTLP's own field names. An app that stores another schema maps it.
  - An export with another key before `resourceLogs` is one record.
- `otlp_protobuf` makes each log record a record of its own protobuf bytes, with its `resource` and `scope` as protobuf context and the same two schema URLs.
  - The frames under one resource or scope share its bytes.
  - `Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord")` reads one into the fields `ndjson` writes for its OTLP/JSON form.
  - Each record, and its body, is a copy.
- `w3c` reads a `#Fields:` line as the column names, and each data line becomes a JSON object for `ndjson` to parse, its keys in column order. It reads a line as `format::w3c` does: a value in `"` is whole and `-` is empty. A line with another count of values than names, or one before a `#Fields:` line, is `FrameError::Malformed`.

## Framing timeouts

A joined record waits `timeout_ms` (1,000) for its next line. The next input or `plan.flush(&mut state, now, &mut out)` releases one that has waited that long, so call `flush` on a timer. Call `plan.finish(&mut state, &mut out)` at the end of the stream.

- `finish` returns a `FrameError` when the end of a stream raises one, such as a last record over `max_bytes`. The records released before it stay in `out`.
- After `finish`, failed or not, the same `FrameState` starts a new stream.
- A line that arrives after the timeout starts a record of its own, whether or not the timer ran first.
- Pass times that never go back.
- `max_lines`, `max_bytes` and `timeout_ms` are each at least 1. A `start` regex that doesn't build, or a bound of 0, fails `FramingPlan::new` with a `FramingConfigError`, and the plan's compile with `PlanError::Framing` holding it.

CSV fed in chunks, with its header row read from the stream, goes through [`format::csv::CsvReader`](formats.md#csv-streams). A parser is shared by every source, so it can't hold the names a stream's first record gave.

## Config

A plan loads from a config like this:

```yaml
chain: syslog > auto        # required: a string, or a list of hops
fallback: raw               # raw, reject, or a parser name
max_depth: 4
max_invocations: 256
framing: { kind: none }
settings:                   # per parser, keyed by its exact name
  "grok:fw": { patterns: ["..."] }
```

`candidates: [cef, leef]` limits what `auto` detects to those two. The list form takes a setting a hop:

```yaml
chain:
  - syslog
  - { format: [cef, leef], prefix: "event." }
  - { field: msg, format: "grok:fw", fallback: reject }
```

- Only `chain` is required. A config that names no parser doesn't load.
- A hop is a string in the chain's grammar, or a table with `format` and any of `field`, `fields`, `each`, `prefix`, `fallback` and `settings`.
- `detect_bodies` (true) detects the body the chain's last parser hands on, a parser `auto` picked included. `false` leaves a bare `syslog` to parse its header alone.

A hop and its settings follow these rules:

- A hop's `settings` entry replaces the plan's for that parser. It applies to the parsers the hop names, its format list and its fallback. An `auto` or `auto*` hop names none, so a key there is stray, and a detected parser's settings go under the plan's `settings`.
- Unknown keys are rejected. So are settings for a parser the chain never runs, and a `fallback` on an `each` hop or one with a list or glob of fields.

What `auto` detects follows these rules:

- Without `candidates`, `auto` detects each detectable parser under `settings` or built by a hop, then every other detectable parser the registry holds, so a configured parser wins a tie with the stock one of its name. A candidate `auto` can't detect fails the compile.
- A registry that gives one parser object under two names gives `auto` one candidate. It carries the name the config built it under, so a resolver mapping `arcsight` to the stock `cef` object, with settings for `arcsight`, has `auto` report `arcsight` for a CEF line. With settings for both names, the first in name order is the one tried. Registering a parser under a name already held keeps that name's place in `auto`'s order.
- An instance such as `gzip:small` is a candidate beside the stock `gzip`, so a record over its cap can still read through the stock one. Name `candidates` to hold `auto` to the instance's limits.
- `auto`, `each`, `field`, `raw` and `reject` are the chain's words, so no parser's format is named one.

The types are plain serde, and `schemars` adds JSON Schema.

## Counters

With the `metrics` feature the plan registers its counters at compile, so a record pays no label lookup. Every name starts `grippo_`, and the config's `name` (default `default`) is the `plan` label, so two plans in one process count apart. Each name is a series per counter, so take it from a small, stable set. The first 64 distinct names a process uses keep a label, and every later one counts under `other`.

| Counter | Counts |
| --- | --- |
| `grippo_parse_layer_total{plan,depth,format}` | A parser that took an input |
| `grippo_parse_detected_total{plan,format}` | An input `auto` or `auto*` gave to this parser |
| `grippo_parse_fallback_total{plan}` | A record that ended `Fallback` or `Rejected` |
| `grippo_parse_truncated_total{plan}` | A record that ended `Truncated` |
| `grippo_parse_error_total{plan,format}` | A parser error |
| `grippo_parse_detection_dropped_total{plan}` | A body detection dropped for passing its limit or budget |

`depth` is 0 at the record. Each parse adds to them as it goes. Threads that share a plan add to the same counters, which slows each parse once two or more threads share it ([the async figures](async.md)). `plan.batch()` gives a scope that parses the same way and adds once, when it's dropped or on `publish()`, so the counters are late by the length of the batch and no more. Grok keeps its tier counts with the batch.

See [the stock formats](formats.md) for what each parser reads.
