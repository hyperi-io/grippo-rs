# Grok

Grok is regex with named sub-patterns: `%{IPV4:client} %{WORD:verb}`. grippo runs each sub-pattern on a typed scanner where it can, and keeps the regex as the exact fallback. A pattern with no `%{...}` is a regex, and its named groups are the fields. `%{IPV4}`, `%{TIMESTAMP_ISO8601}`, `\d+`, `[^ ]+` and the rest each run on a scanner exact to the regex. It is the Grok box in [grippo architecture](architecture.md).

The module, its features and where it lives:

| Module | Features | Source | Reports |
| --- | --- | --- | --- |
| `grippo::grok` | `grok`, and `backtracking` for lookaround | `crates/grippo/src/sub/grok/grok/` | `Tier::Field`, `Regex` or `Backtracking` |

A pattern takes the fastest of four routes it qualifies for:

| Route | Takes | Runs as |
| --- | --- | --- |
| Code generated ahead | A stock format written `^%{NAME}$` | Rust checked in to grippo |
| `grok!` | A pattern fixed in your code | Rust written when your crate compiles |
| Native steps | A run-time pattern that lowers | Steps over the [field scanners](field.md) |
| Regex | Anything the steps can't take | The linear regex engine |

`grok!` is the one you pick in code, so it isn't drawn. See [what lowers to native steps](#what-lowers-to-native-steps).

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
  accTitle: L4 Detail -- Grok routes
  accDescr: A grok pattern is expanded to regex text first. A lone stock format written with both anchors runs code generated ahead. Any other pattern that lowers runs as native steps on the field scanners and literal tests. The rest runs on the regex engine.
  pattern(["<b>Pattern expanded</b>"])
  stock{"<b>Stock, anchored?</b>"}
  code("<b>Generated code</b>")
  lowers{"<b>Lowers?</b>"}
  steps("<b>Native steps</b><br/><span>field scanners</span>")
  regex("<b>Regex engine</b><br/><span>regex-automata</span>")
  pattern --> stock
  stock -->|"yes"| code
  stock -->|"no"| lowers
  lowers -->|"yes"| steps
  lowers -->|"no"| regex
  class regex ext
  class stock,lowers decision
  class pattern,code,steps part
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

*Figure 1. L4 Detail -- Grok routes. The first branch takes a lone `^%{NAME}$` on the stock library in the Rust dialect. Generated code and native steps hand a line they can't settle to the regex.* Up: [L3 Components -- grippo](architecture.md).

`Grok::explain` says which route each pattern took. For a lone regex, native or stock pattern on `x86_64` it also says what the pattern costs. Read it after any change to a pattern. A pattern that lands on the regex is one to rewrite, or to accept on purpose. A stock format parser such as `syslog` or `cef` costs less than a grok pattern for the same line, so use grok for the lines no stock parser reads. Build a `Grok` once at startup and share it. Each thread keeps its own buffers for steps and captures, shared by every `Grok`.

```rust
use grippo::grok::Grok;
use grippo::parse::{Fields, Parsed, Parser};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let line = b"2026-12-16T01:02:03Z started";
    let grok = Grok::builder("grok:app")
        .pattern("^%{TIMESTAMP_ISO8601:ts} %{GREEDYDATA:msg}$")
        .build()?;
    let mut out = Fields::new();
    let hit = matches!(grok.parse(line, &mut out), Ok(p) if p != Parsed::NoMatch);
    print!("{}", grok.explain());
    Ok(())
}
```

## Captures

A suffix on a name sets the field's name, its type and what the parser does to the value:

- `%{NAME:field}` writes `field`, and `%{NAME:[a][b]}` writes `a.b`. A dot inside a bracket is part of the key: `%{NAME:[a.b][c]}` writes `["a.b"].c` (see [field names](parse.md#field-names)). `%{NAME}` writes nothing.
- `:int`, `:long` and `:integer` hint `Int`, `:float`, `:double` and `:number` `Float`, `:boolean` `Bool`. The `FieldSink` decides what to store.
- `:lowercase` and `:uppercase` change an ASCII value's case, and `:nullif(-)` writes nothing when the value is `-`.
- `%{:ts:date(%d/%b/%Y:%H:%M:%S %z)}` builds the matcher from a strptime format in jiff's dialect and hints `Timestamp`. `%{NAME:ts:date(...)}` keeps `NAME`'s matcher and takes the hint. `%{:ts:chrono(FORMAT)}` does the same for a chrono-dialect format, with the `time` feature (see [chrono's format strings](time.md#chronos-format-strings)).
- `%{NAME:field=regex}` defines `NAME` inside the pattern, at the first `=` outside a suffix's parentheses, so `%{NOTSPACE:v:nullif(=)}` is a filter. An inline `(?<name>...)` captures as well.
- A name captured twice collects both values. A name in two branches of an alternation writes the branch that matched.
- A group that took no part writes nothing. One that matched nothing writes the empty string, unless `GrokBuilder::drop_empty(true)` is set: then it writes nothing too.

## The pattern library

The library is built into the `grok` feature. Most of it is derived from the upstream grok pattern library, with corrections. The `formats` set is grippo's own, each definition written from its format's documentation. A name with a native scanner, such as `IPV4` or `NUMBER`, takes the definition grok patterns have long used (see [where the definitions differ](field.md#where-the-definitions-differ) and [provenance](provenance.md)).

`Library::add` and `add_file` add or replace definitions. `add_json` reads a JSON object of `"NAME": "definition"` pairs.

Where a format's documentation and an older definition of the same name disagree, the documentation wins. `SYSLOG5424SD` follows RFC 5424. `SYSLOG5424PRI` and `PROG` keep the upstream library's wider reading. `SYSLOG5424PRI` takes any number and `PROG` takes a tag that runs through a `:`. Define the name yourself for a narrower one.

`GrokBuilder::aliases(library)` gives a parser definitions of its own. A name in its patterns, or in another alias, finds the alias before the library. A library definition's own references still find the library, so an alias `PORT` changes `%{PORT}` in a pattern and leaves `%{HOSTPORT}` as it was. An alias that reaches itself fails the build with `GrokBuildError::Expand`, holding `GrokError::Cycle`.

A name nothing defines fails the build with `GrokBuildError::Expand`, holding `GrokError::Unknown`. `GrokBuilder::unknown(".+?")` expands it to that definition instead, for an engine that reads unknown names that way.

### IP addresses

`IPV4` and the IPv4 half of `IP` and `IPORHOST` take each octet 0 to 255, leading zeros allowed, as the upstream library does. So `999.1.1.1` doesn't match as an address. The check is in the definition, so a later alternative still gets its turn and `IPORHOST` takes `999.1.1.1` as a host name. `IPV4` refuses only a digit on either side, as upstream does. `10.0.0.1host` and `abc10.0.0.1` give `10.0.0.1`, and `1.2.3.4567` gives no match.

`IPV6` ends its zone (the `%name` after an address) at the first character RFC 6874 leaves reserved. So `fe80::1%eth0 up` ends before the space. `GrokBuilder::wide_ipv6_zone(true)` reads the zone as a `%` and every character to the end of the line, as the upstream library does. It covers `IPV6` and the IPv6 half of `IP` and `IPORHOST`, and it runs on native steps. What follows the zone can still take the end of the line back, so `^%{IPV6:a} up$` on `fe80::1%eth0 up` gives `fe80::1%eth0`. With `validate(true)` as well, the address is read whole as below and its zone still runs to the end of the line.

`GrokBuilder::validate(true)` reads `IPV6` and the IPv6 half of `IP` and `IPORHOST` as one whole address. The default regex is the upstream alternation, which cuts `2001:db8::1x` to `2001:db8::1`, `from 12345::1` to `2345::1` and `::ffff:1.2.3.4` to `::ffff:1`. With validate on:

- Each form of address takes its longest match, and no word character may sit beside it. So those three give no match, no match and `::ffff:1.2.3.4`.
- An address that a `:` or `.` beside it would extend is refused. `1::2::3`, nine groups and `2001:db8::1.5` give no match. A `:` that extends nothing and a sentence's closing `.` are fine, so `2001:db8::1.` matches.
- A zone ends the address, so what follows it isn't tested. `^%{IPV6:a}:%{INT:p}$` on `fe80::1%eth0:80` gives `fe80::1%eth0`.
- A refused address leaves the next branch its turn at the same start, because the check is in the definition. `IPORHOST` on `1::2::3 web-01` gives the host name `1`, and `from 1::2::3 to 2001:db8::7` finds the second address. That holds inside `URIHOST`'s brackets and on the backtracking [tier](strmatch.md#tiers) too.

### Numbers

`NUMBER` and `BASE10NUM` give digits back to what follows, so `^%{NUMBER:a}%{INT:b}$` takes `1234` and `5` from `12345`. `GrokBuilder::atomic_number(true)` reads both as atomic groups, as the upstream library does. A number then keeps its longest match, so `^%{NUMBER:a}%{INT:b}$` would match nothing on `12345`. A pattern builds when its steps show that what follows can't start with a character a number holds, as after a space, a word or the end of the line. It builds too when what follows can't start on a shorter end, as `%{SPACE}%{WORD}` can't after a digit, or would match from the longest end as well, as `.*` does at the end of a whole line. Any other fails with `GrokBuildError::Atomic`. Add it with `backtracking_pattern` instead, and the atomic group runs as written, so that pattern matches nothing on `12345`.

With or without the option, a number never starts just after a digit, `.`, `+` or `-`, as upstream. `%{NUMBER:n}` on `+-1e3` gives `3`, and `%{WORD:w}-%{NUMBER:n}` doesn't match `build-42`.

### Lookarounds and the backtrack budget

The IPv4 and number checks are lookarounds, which the linear engine can't run. Each field's `regex` keeps them as written, and `expand` returns the regex with them. The regex tier keeps the linear engine's match where it passes them. Where the match fails one, fancy-regex reads the record from that match's start with the lookarounds as written, so the next branch there still gets its turn.

Each pattern searches once a record. The fancy-regex searches a record runs, on this tier and the backtracking one, share 1,000,000 backtracks, which is fancy-regex's default for one search. The budget is split evenly among the patterns that can run a search, and a search past its share returns `ParseError::Limit`. The budget counts backtracks and not every step, so a search's time also grows with the line.

## How a line is matched

A parser with one pattern, or a list where every pattern starts with `^`, tries its native steps from the start of the line, before any regex pass. A match from the start is the leftmost one, so the regex would agree.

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
  accTitle: L4 Detail -- Grok match, one pattern
  accDescr: A parser with one pattern, when recent lines mostly matched, tries its native steps from the start of the line. A match writes the fields. Any other outcome takes the regex path.
  line(["<b>Line read</b>"])
  first("<b>Steps from the start</b>")
  hit{"<b>Matched?</b>"}
  native(["<b>Fields from steps</b>"])
  path(["<b>Regex path</b>"])
  line --> first
  first --> hit
  hit -->|"yes"| native
  hit -.->|"no"| path
  class first load
  class hit decision
  class line,native,path part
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

*Figure 2. L4 Detail -- Grok match, one pattern. The `no` branch continues in Figure 3.* Up: [L3 Components -- grippo](architecture.md).

The first try runs on a small work budget, because steps that fail can backtrack where the regex's lazy DFA (a one-pass matcher) rejects in one pass. Where every pattern starts with `^` (but not under Oniguruma, where `^` matches at each line), a miss the steps settle is the answer and no DFA pass follows it.

Each parser keeps a score of recent lines. A run of misses turns the first try off, and repeated first tries that ran out of budget do the same. Lines the steps match from the start inside the budget turn it back on. Start a pattern with `^` when the line starts there, because an anchored pattern rejects a miss at its first step.

A stock pattern on the stock library takes its first try in compiled code, under the same score. A line the code can't settle counts once against it. While the try is off the code doesn't run, and lines the steps match from the start turn the try back on, as for the steps.

## The regex path

A list of patterns, and a lone pattern its steps couldn't settle, asks the regex's lazy DFA. One pass rejects the line, or picks the pattern and where it starts.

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
  accTitle: L4 Detail -- Grok match, regex path
  accDescr: The regex's lazy DFA looks for a match in a line. With no match the parser stops. On a match the native steps run once from its start. When they decide, their fields are written. When they cannot, the regex's captures are written.
  subgraph stage_1["Stage 1"]
    direction LR
    line(["<b>Line read</b>"])
    found{"<b>Match?</b>"}
    steps("<b>Native steps</b>")
    miss(["<b>No match</b>"])
  end
  subgraph stage_2["Stage 2"]
    direction LR
    sure{"<b>Decided?</b>"}
    native(["<b>Fields from steps</b>"])
    regex(["<b>Fields from regex</b>"])
  end
  line --> found
  found -->|"yes"| steps
  found -.->|"no"| miss
  sure -->|"yes"| native
  sure -.->|"no"| regex
  stage_1 --> stage_2
  class steps load
  class found,sure decision
  class line,miss,native,regex part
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
  style stage_1 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style stage_2 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
```

*Figure 3. L4 Detail -- Grok match, regex path. The `no` branches are the paths that leave the native steps.* Up: [L3 Components -- grippo](architecture.md).

A line that lacks a literal every match must hold is turned away before any regex pass. A lone pattern gets this check. The literal likeliest to be missing is looked for first, chosen by the rarity of its bytes.

A line that holds that literal and misses later pays for one more search. Each check keeps a score, and a check that turns away fewer than one line in four switches itself off. It then retries now and then to come back on.

On this path the steps run once, from the start the DFA found. A line whose first try ran out of budget skips them and takes the regex's captures. On this path the steps get a larger budget, and a line that spends it, or that the steps leave in doubt, takes the regex's captures too. See [what each case costs](benchmarks.md#grok-against-pcre2-jit).

## What lowers to native steps

To lower a pattern is to run it as native steps over the field scanners instead of the regex engine. A pattern lowers when it holds these and nothing else:

- literal text and `%{NAME}` references
- raw classes (`[a-z]`, `.`, `\d`, `\s`, `\w`) with `+`, `*`, `?` or `{m,n}`
- `(?:a|b)` choices, `(?:...)?` optional groups, `(...)` groups and `(?<name>...)` captures
- `\b`, `^` and `$`
- the flags `(?i)` and dotall, which is `(?s)` and under Oniguruma `(?m)`, inline, or `(?i:...)` as a group

A list lowers when every pattern does, anchored or not. The lazy DFA picks the pattern and where it starts, and that pattern's steps read the fields from there. A lowered parser reports `Tier::Field`.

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
  accTitle: L4 Detail -- Where a pattern runs
  accDescr: A pattern runs on the first tier that can answer it. One byte or a set of literals is a scan, with no engine. A grok or regex pattern that lowers runs on the field scanners, as native steps or generated code. Only a pattern neither can take falls back to the regex engine, and backtracking runs only when a build turns it on.
  lit{"<b>Byte or literals?</b>"}
  scan("<b>Byte or literal scan</b><br/><span>memchr, aho-corasick</span>")
  lowers{"<b>Lowers?</b>"}
  steps("<b>Field scanners</b><br/><span>native steps or generated code</span>")
  regex("<b>Regex engine, fallback</b><br/><span>regex-automata</span>")
  back("<b>Backtracking</b><br/><span>fancy-regex, opt-in</span>")
  lit -->|"yes"| scan
  lit -->|"no"| lowers
  lowers -->|"yes"| steps
  lowers -->|"no"| regex
  regex -.->|"lookaround, backrefs"| back
  class regex,back ext
  class lit,lowers decision
  class scan,steps part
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

*Figure 4. L4 Detail -- Where a pattern runs. A pattern runs on the first tier that can answer it. `strmatch` takes one byte or a set of literals as a scan. In grok, a pattern that lowers runs on the field scanners, and only a pattern they can't take falls back to the regex engine.* Up: [L3 Components -- grippo](architecture.md).

Two things keep a pattern on the regex, and `Grok::blocked()` names which:

- Syntax outside that list, such as a repeated group that holds a capture.
- An unanchored pattern that starts with a counted run of more than 16 characters. A leading unbounded run lowers when nothing but `^` or an open group comes before it, so `\b\d+` stays on the regex.

`GrokBuilder::strict(true)` fails the build on one instead. The limits are:

- A pattern expands to at most 1 MiB (`GrokError::TooLarge`), and definitions nest 64 deep (`GrokError::TooDeep`). Both are `ErrorClass::Limit` errors, held in `GrokBuildError::Expand`.
- A list builds one combined regex, and each pattern's own regex on the first record that needs it, so memory grows with the list's length.
- A pattern of more than 8,192 references, or groups and definitions nested past 250, stays on the regex.
- A repeated group runs at most 127 passes on the steps, shared with any group nested in it, and leaves a longer record to the regex. The exception is a greedy group where nothing after it can start where a pass starts and each pass has one end. Its passes then run in turn with no limit, as RFC 5424's structured data does.

A field that is one class repeated (`%{DATA}`, `%{NOTSPACE}`, `%{GREEDYDATA}`) tries its ends in the regex's order, and a choice tries its branches in order. Any other field settles its end per record. The field regex's DFA lists every end it can reach, and when one of those alone lets the rest of the pattern start, the regex has to end the field there as well.

`GrokBuilder::shadow(n)` takes a `NonZeroU32` and runs every `n`th line on the regex beside the steps. It counts a disagreement. When the steps take more than twice the regex's time it runs the regex first, and it switches back when they don't. See [the counters](benchmarks.md#metrics).

## Lists and dialects

`Grok::builder("grok:firewall").pattern(a).pattern(b)` runs the patterns as one search. The match that starts earliest wins, and a tie goes to the pattern listed first. The parser's signature is the literals every match starts with, when there are 64 or fewer. A caller reads it from `Parser::signature()`, and a parser with a backtracking pattern checks it before that search. Put every pattern for one source in one `Grok` and not one parser each, so the line is searched once.

`Grok::parse_indexed` parses as `parse` does and returns the winning pattern's place in the list, `None` for no match.

### Whole lines

`GrokBuilder::span(Span::Whole)` runs each pattern as grok functions that wrap it in `\A...\z` do. The pattern has to match the whole line, and `.` matches a newline everywhere, library definitions included. Every match starts where the line does, so the first pattern in the list that matches wins.

```rust
use grippo::grok::{Dialect, Grok, Library, Span};
use grippo::parse::Fields;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let line = b"10.1.2.3:8443";
    let mut out = Fields::new();
    let mut aliases = Library::empty();
    aliases.add("SEP", "(?: port |[p#.])");
    let grok = Grok::builder("grok:addr")
        .pattern(".*?^%{IPV4:ip}:%{PORT:port}$.*")
        .pattern(".*?^%{IPV6:ip}%{SEP}%{PORT:port}$.*")
        .aliases(aliases)
        .dialect(Dialect::Oniguruma)
        .span(Span::Whole)
        .drop_empty(true)
        .build()?;
    let won = grok.parse_indexed(line, &mut out)?;
    Ok(())
}
```

- In the Oniguruma dialect, `^` and `$` inside the pattern still match at lines. A final `$` takes no line terminator: `%{WORD}$` doesn't match `a\n`.
- `.*?P.*` is how such patterns search for `P` anywhere. It keeps its place in the list, where the default span would let a later pattern that starts earlier win.

To port a grok function that matches whole lines and tries its patterns in order, use `Dialect::Oniguruma`, `Span::Whole`, `drop_empty(true)` and `aliases`, and read the winner from `parse_indexed`. From VRL, add `ascii_classes(false)`, `atomic_number(true)` and `lossy_utf8(true)`.

`lossy_utf8(true)` reads each invalid UTF-8 sequence of a line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA` match it and a capture that holds one holds the U+FFFD. The default leaves a line with an invalid byte as bytes, where no `.` takes the byte. A valid line costs one UTF-8 check and is read as it is. A repaired line copies its fields out, since they lie in the repaired copy.

### Dialects

Three dialects read a pattern:

- `Dialect::Rust` reads it as written. It is the default, and what every library definition builds in.
- `Dialect::Oniguruma` reads it as Oniguruma's Ruby syntax does, as joni and Onigmo run it (Elasticsearch, Logstash, Fluent Bit):
  - `^` and `$` match at lines, and a final `$` allows one line terminator.
  - `(?m)` lets `.` cross a newline.
  - `\<` and `\>` are the brackets, `\h` is a hex digit and `\R` is one line break.
  - `\d`, `\w` and `\s` are ASCII. `ascii_classes(false)` reads them as Oniguruma's default syntax does, in VRL and the `grok` crate.
  - `\b` and the POSIX brackets such as `[[:alpha:]]` are Unicode.
- `Dialect::Pcre` reads it as a PCRE engine does:
  - `\<` and `\>` are the brackets.
  - A `[` inside a class is the bracket unless it opens `[:name:]`.
  - A branch-reset group `(?|...)` is a plain group.

`Dialect` is the crate-wide `grippo::Dialect`, and `grippo::grok::Dialect` names the same type. grok reads the Rust, Oniguruma and PCRE dialects. `Dialect::Java`, `Dialect::JavaScript` and `Dialect::Python` fail the build with `GrokBuildError::Expand`, holding `GrokError::Dialect`, because grok's native steps don't read their meanings. `strmatch` reads [Java, PCRE2, JavaScript and Python](dialects.md#java-regexes). Its `Dialect::Pcre` is PCRE2 as pcre2test reads it, strict where grok's reading is lenient.

In both the Oniguruma and PCRE dialects a `{` that opens no interval is the brace, and `{,n}` is `{0,n}`. Oniguruma names a group `(?'name'...)` or `(?<NAME:field:type>...)`. A name may hold dots: `(?<user.name>...)` writes the field `user.name`, and `\k<user.name>` reads it back where the pattern backtracks.

`INT`, `NUMBER`, `PORT` and the other numeric stock patterns read `[0-9]` in every dialect, so a captured number is ASCII digits. `number_from_hint` reads one as `i64`, then as `u64`, and gives `None` past that, so the caller keeps the text. `UNIXPATH` takes a Unicode letter, mark or digit in every dialect. Under Oniguruma a pattern with `\d`, `\w`, `\s` or a POSIX bracket, written or inside a definition such as `%{WORD}` or `%{NOTSPACE}`, runs its native steps on an ASCII line only. A line with a byte past ASCII takes the regex, which reads the classes as Oniguruma does. `[[:alpha:]]` in the Rust dialect stays ASCII, as Rust's syntax has it.

Oniguruma has two readings of `\d`, `\w` and `\s`. Its Ruby syntax, which joni runs in Elasticsearch and Logstash and Onigmo in Fluent Bit, reads them ASCII, so `\w` leaves out U+00E9. Its default syntax, which VRL's `parse_groks` and the `grok` crate run, reads them Unicode, so `\w` takes it. `Dialect::Oniguruma` is the first. `GrokBuilder::ascii_classes(false)` is the second, with `\w` the set C Oniguruma has. Rust's lacks U+00B2, U+00B3, U+00B9 and U+00BC to U+00BE, which `\w` takes outside a class only, and has U+200C and U+200D, which neither takes. `\d` and `\s` are Rust's own sets, which match C Oniguruma's. The later of `dialect` and `ascii_classes` sets the reading, and the setter does nothing under another dialect. Native steps still answer an ASCII line only, so the option costs nothing on a line the steps take. `\b` is Rust's on the 8 code points where `\w` differs, so it differs from both engines there.

Oniguruma's `\R` is `\r\n`, else one of LF, VT, FF, CR, NEL (U+0085), LS (U+2028) or PS (U+2029), so a pattern ending `%{DATA:msg}\R` reads Windows text as its LF twin: GREEDYDATA still takes the `\r`, as the upstream grok pattern library's does. `\R` runs on the regex, not the native steps, and a class like `[\R]` doesn't build. Oniguruma holds the pair whole once matched, and the regex can give back the `\n`, so `\R\n` finds `\r\n` under Oniguruma and not under the regex engine.

A PCRE possessive repeat of one class, such as `[^"]*+`, builds where it equals the greedy repeat. Elsewhere the build fails with `GrokBuildError::Possessive`, because the greedy repeat would match lines PCRE doesn't. `expand` keeps a possessive repeat as written. Two PCRE readings aren't applied: `$` doesn't match before a final newline, and `\d`, `\w` and `\s` stay Unicode.

With `backtracking`, `GrokBuilder::backtracking_pattern` adds a pattern that runs on fancy-regex when the linear engine rejects it: lookaround, a backreference, an atomic group. Each such pattern opts in by itself, because a backtracking search has no worst-case bound. One that opts in but needs none stays on the linear engine. The parser reports `Tier::Backtracking`, and a search that passes its share of the [backtrack budget](#lookarounds-and-the-backtrack-budget) returns `ParseError::Limit`. A backtracking pattern isn't searched once an earlier-listed pattern has matched at the start of the line.

## Compiled at build time

`grippo_macros::grok!` writes a pattern as Rust when your crate builds. Each literal, field scanner and run becomes a line of code, with no step interpreter and no regex pass for a line the code settles. It returns a `&'static grippo::grok::Compiled`, which is a `Parser` like any other.

```rust
let cri = grippo_macros::grok!(
    "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$"
);
```

- The pattern has to start with `^`, in the Rust dialect, against the stock library.
- The regex stays behind the code. A line the code can't settle goes to the same pattern built at run time, so the fields are always the regex's.
- A pattern the compiler can't take is a compile error that says why. Build that one at run time.
- A lazy run inside a repeated group, such as `(?:x.*?,%{INT})+`, settles a pass at the first literal it reaches. A pass that then misses goes to the regex, which tries the run up to its next one.
- Keep `grippo` and `grippo-macros` on the same version, and turn on `grippo`'s `grok` feature.

The stock formats come compiled. A lone `^%{NAME}$` on the default library in the Rust dialect, with the default span and no aliases, `validate`, `wide_ipv6_zone` or `atomic_number`, runs code generated ahead, and `explain` says so. A format stays on the steps or the regex when it has a repeated group that writes a field, a named optional group, a repeated group in a `(?<name>...)` group unless that group is greedy and held (what follows can't start where a pass starts), more than 64 fields, or a zero-width check such as `\b`.

grippo adds definitions for formats the usual grok names don't cover: `KLOG` and `GLOG`, `NGINX_ERROR`, `INGRESS_NGINX`, `VPC_FLOW_V2` and `ALB_ACCESS_LOG`. See [what compiled code costs](benchmarks.md#compiled-at-build-time) against the run-time path and hand-written parsers.

Use `grippo_macros::grok!` for a pattern known at compile time. Its compile error names the part that keeps it on the run-time path.

See [compose](compose.md) to build a parser from the primitives with no pattern text.
