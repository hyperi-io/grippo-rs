# Grok

Grok is regex with named sub-patterns: `%{IPV4:client} %{WORD:verb}`. grippo runs each sub-pattern on a typed scanner where it can, and keeps the regex as the exact fallback. A pattern with no `%{...}` is a regex, and its named groups are the fields. It is the Grok box in [grippo architecture](architecture.md).

If your code uses the grok crate, [move its dependency and import to grippo](grok-crate.md). Python code on pygrok [changes its import](pygrok.md).

The module, its features and where it lives:

| Module | Features | Source | Reports |
| --- | --- | --- | --- |
| `grippo::grok` | `grok`, and `backtracking` for lookaround | `crates/grippo/src/sub/grok/grok/` | `Tier::Field`, `Regex` or `Backtracking` |

A pattern takes one of four routes. You pick `grok!` in code, so Figure 1 leaves it out.

| Route | Takes | Runs as |
| --- | --- | --- |
| Code generated ahead | A stock format written `^%{NAME}$` | Rust checked in to grippo |
| `grok!` | A pattern fixed in your code | Rust written when your crate compiles |
| Native steps | A run-time pattern that lowers | Steps over the [field scanners](field.md) |
| Regex | Anything the steps can't take | The linear regex engine |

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

- `%{NAME:field}` writes `field`, and `%{NAME:[a][b]}` writes `a.b`. A dot inside a bracket is part of the key: `%{NAME:[a.b][c]}` writes `["a.b"].c` (see [field names](parse-reference.md#field-names)). `%{NAME}` writes only what `NAME`'s own definition captures.
- `:int`, `:long` and `:integer` hint `Int`, `:float`, `:double` and `:number` `Float`, `:boolean` `Bool`. The `FieldSink` decides what to store.
- `:lowercase` and `:uppercase` change an ASCII value's case, and `:nullif(-)` writes nothing when the value is `-`.
- `%{:ts:date(%d/%b/%Y:%H:%M:%S %z)}` builds the matcher from a strptime format in jiff's dialect and hints `Timestamp`. `%{NAME:ts:date(...)}` keeps `NAME`'s matcher and takes the hint. `%{:ts:chrono(FORMAT)}` does the same for a chrono-dialect format, with the `time` feature (see [chrono's format strings](time-reference.md#chronos-format-strings)).
- `%{NAME:field=regex}` defines `NAME` inside the pattern, at the first `=` outside a suffix's parentheses, so `%{NOTSPACE:v:nullif(=)}` is a filter. No other pattern of a list reads that definition. An inline `(?<name>...)` captures as well.
- A `%{` is a reference anywhere but in a class or after a backslash, in a `(?x)` comment too, so a name in a comment has to be one the library defines.
- A name captured twice collects both values. A name in two branches of an alternation writes the branch that matched.
- A group that took no part writes nothing. One that matched nothing writes the empty string, unless `GrokBuilder::drop_empty(true)` is set: then it writes nothing too.

## What lowers to native steps

Native steps read patterns built from these:

- literal text and `%{NAME}` references
- raw classes (`[a-z]`, `.`, `\d`, `\s`, `\w`) with `+`, `*`, `?` or `{m,n}`
- `(?:a|b)` choices, `(?:...)?` optional groups, `(...)` groups and `(?<name>...)` captures
- `\b`, `^` and `$`
- the flags `(?i)` and dotall, which is `(?s)` and under Oniguruma `(?m)`, inline, or `(?i:...)` as a group

A list lowers when every pattern does, anchored or not. In a list where some don't, the others keep their steps and the parser reports `Tier::Regex`. A list with a pattern on the backtracking tier runs no steps. A lowered parser reports `Tier::Field`.

Lookaround and backreferences need the backtracking tier: add the pattern with `backtracking_pattern`.

`Grok::blocked()` says why a pattern stays on the regex. Common causes:

- Syntax outside that list, such as a repeated group that holds a capture.
- An unanchored pattern that starts with a counted run of more than 16 characters. A leading unbounded run lowers when nothing but `^` or an open group comes before it, so `\b\d+` stays on the regex.

`GrokBuilder::strict(true)` fails the build on one instead. The size [limits](grok-reference.md#limits-on-lowering) are in the reference.

## Lists

`Grok::builder("grok:firewall").pattern(a).pattern(b)` makes one list of patterns. The match that starts earliest wins, and a tie goes to the pattern listed first. The parser's signature is the literals every match starts with, when every pattern has them and there are 64 or fewer. A caller reads it from `Parser::signature()`, and a parser with a backtracking pattern checks it before that search. Put every pattern for one source in one `Grok` and not one parser each.

A list asks the cheapest engine that can answer. While recent lines mostly settle there, a list of up to 64 patterns starts with one of two first tries:

- The steps at each place a match can start, when the patterns aren't all anchored and each starts with one of a few literals.
- Otherwise each pattern that can start with the line's first byte, at the line's start alone.

A line that leaves open goes to a search:

1. The patterns' own regexes, in a list of up to 16. The patterns whose literals the line lacks are left out, and at most one of the rest may have to read the whole line.
2. The combined regex's lazy DFA, in one pass for every pattern.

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

## More

- [How grok matches a line](grok-matching.md): the first try, the regex path and what each turns away.
- [The grok reference](grok-reference.md): the pattern library, fields of your own, addresses, numbers and dialects.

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

See [compose](compose.md) to build a parser from the primitives with no pattern text.
