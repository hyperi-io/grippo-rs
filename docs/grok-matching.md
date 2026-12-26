# How grok matches a line

What a built [`Grok`](grok.md) does with each line, and what turns a line away early.

## How a line is matched

A parser with one pattern tries its native steps from the start of the line, before any regex pass, while that first try pays off. A match from the start is the leftmost one, so the regex would agree. A list may first reject a line in one DFA pass, then tries its patterns at the line's start, or at each literal their matches start with ([Lists](grok.md#lists)).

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
  accDescr: A parser with one pattern, while its first try is on, runs its native steps from the start of the line. A match writes the fields. A miss the steps settle on an anchored pattern is no match. Anything else takes the regex path.
  line(["<b>Line read</b>"])
  first("<b>Steps from the start</b>")
  hit{"<b>Outcome?</b>"}
  native(["<b>Fields from steps</b>"])
  miss(["<b>No match</b>"])
  path(["<b>Regex path</b>"])
  line --> first
  first --> hit
  hit -->|"match"| native
  hit -->|"anchored miss"| miss
  hit -.->|"otherwise"| path
  class first load
  class hit decision
  class line,native,miss,path part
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

*Figure 1. L4 Detail -- Grok match, one pattern. The regex path continues in Figure 2.* Up: [L3 Components -- grippo](architecture.md).

The first try runs on a small work budget, because steps that fail can backtrack where the regex's lazy DFA (a one-pass matcher) rejects in one pass. Where every pattern starts with `^` (but not under Oniguruma, where `^` matches at each line), a miss the steps settle is the answer and no DFA pass follows it, so start a pattern with `^` when the line starts there.

Each parser keeps a score of recent lines. A run of misses turns the first try off, and repeated first tries that ran out of budget do the same. Lines the steps match from the start inside the budget turn it back on.

A lone `^%{NAME}$` that grippo ships compiled code for takes its first try there, on the stock library and under the same score. A line the code can't settle counts once against it. While the try is off the code doesn't run, and lines the steps match from the start turn the try back on, as for the steps.

## The regex path

A line the steps couldn't settle goes to the regex, which rejects it or picks the pattern and where it starts. A list may search with its patterns' own regexes instead ([Lists](grok.md#lists)).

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
  accDescr: The regex looks for a match in a line. With no match the parser stops. On a match the native steps run once from its start. When they decide, their fields are written. When they can't, the regex's captures are written.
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

*Figure 2. L4 Detail -- Grok match, regex path. The first `no` is a line the regex rejects, the second a match the steps couldn't settle.* Up: [L3 Components -- grippo](architecture.md).

A line that lacks a literal every match must hold is turned away before any regex pass. A list checks each pattern's literals the same way. The literal likeliest to be missing is looked for first, chosen by the rarity of its bytes.

A line that holds that literal is then searched for the other required literals in order. Each check keeps a score, and a check that turns away fewer than one line in four switches itself off. It then retries now and then to come back on.

On this path the steps run once, from the start the DFA found. Where the first try ran out of budget at that start, the line skips them and takes the regex's captures. Their budget here is larger, and a line that spends it, or that the steps leave in doubt, takes the regex's captures too. See [what each case costs](benchmarks.md#grok-against-pcre2-jit).
