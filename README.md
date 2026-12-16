# grippo

Grok, regex, CEL and scrubbing on typed primitives. Up to 8 times faster than the stock Rust regex.

<!-- BADGES:START -->
[![Build Status](https://github.com/hyperi-io/grippo-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/grippo-rs/actions)
[![Crates.io](https://img.shields.io/crates/v/grippo?logo=rust)](https://crates.io/crates/grippo)
[![Rust Version](https://img.shields.io/crates/msrv/grippo?logo=rust)](https://github.com/hyperi-io/grippo-rs/blob/main/Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://www.apache.org/licenses/LICENSE-2.0)
<!-- BADGES:END -->

grippo is a Rust library for parsing, matching, filtering and scrubbing data from any source: logs, events, JSON, XML, or a format you compose yourself. It tells you how each rule will run before you run it.

grippo is a consolidation and port of the parser optimisation code from HyperI's [dfe-transform-elastic](https://github.com/hyperi-io/dfe-transform-elastic) and other dfe components and the lessons learned building it. [docs/origins.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/origins.md) has the approach and why.

## How fast

Used to run this on regex, grok or a format crate? grippo does the same job in fewer instructions. Averages, against what you'd otherwise use:

| Job | What you'd use | grippo, N times fewer instructions on average |
| --- | --- | --- |
| Run a grok pattern | regex `captures` | 2.53 |
| Run a stock grok pattern (`^%{NAME}$`) | regex `captures` | 3.70 |
| Run a grok pattern | the `grok` crate | 19.7 |
| Run a stock grok pattern (`^%{NAME}$`) | the `grok` crate | 38.7 |
| Run a list of grok patterns | one regex a pattern | 2.39 |
| Match a regex | the regex crate | 1.75 |
| Find any of a word list | a regex alternation | 2.29 |
| Find any of a word list | aho-corasick | 1.90 |
| Parse a timestamp | jiff | 2.20 |
| Parse a timestamp | chrono | 3.28 |
| Read CSV | the csv crate | 5.11 |
| Read W3C log lines | the csv crate | 14.4 |
| Read an HTTP message | httparse | 1.18 |
| Read a user agent | ua-parser | 1.24 |
| Write parsed fields as JSON | serde_json `Value` built by hand | 1.70 |
| Split a stream into records | serde_json | 5.98 |
| Split a stream into records | rmp-serde | 2.32 |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | 1.72 |
| Pick the first of 986 CEL rules that matches | hand-written sonic-rs reads and a `HashMap` | 1.51 |
| Test an address against a list of networks | a hand-written matcher | 12.0 |
| Read a decimal number | `str::parse` | 1.73 |
| Read INI, TOML, MessagePack or protobuf | the crate grippo wraps for each | 1.00 to 1.05 |

N is the geometric mean, the fair average for ratios, of the other code's instructions over grippo's across a job's rows.

Counted on the bench host (an Intel Core i7-1255U, one core pinned), release build with fat LTO, `x86-64-v3` and PCLMULQDQ, no PGO or BOLT, 5 repeats, 13 Dec 2026. [docs/performance.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/performance.md) has where grippo still loses and the how and why, [docs/benchmarks.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/benchmarks.md) the method and every row.

## Optimised Primitives

grippo is built from optimised tuned typed primitives, one per sub-pattern: a literal, an IPv4 address, a timestamp, a run of non-space. Each matches one thing and nothing else, so it doesn't carry the cost of a general engine's machinery.

Rust's regex crate is already pretty good. But purpose-built code usually beats general-purpose code. So grippo breaks a pattern down level by level (the format, each field, each sub-pattern), rewrites each piece as a primitive and hands what's left (if anything) to the regex crate.

Compose them. `compose` joins primitives into a parser with no pattern text:

```rust
use grippo::compose::{field, literal, until};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let parser = literal("<")
        .then(field("NONNEGINT").named("pri"))
        .then(literal(">"))
        .then(until(" ").named("host"))
        .then(field("GREEDYDATA").named("msg"))
        .build("compose:pri")?;
    Ok(())
}
```

That's the route to take for a new format. A composed parser runs on the same steps as the grok pattern it mirrors, gives the same fields, and costs no more.

Every matcher and parser reports a worst-case tier: `Fixed`, `Byte`, `Literal`, `LiteralSet`, `Field`, `Regex` or `Backtracking`, cheapest first. Most also report a cost in ns, measured on our bench host. A build can reject any pattern below the tier you set, so a slow rule fails when it loads.

[docs/compose.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/compose.md) has the parts, and [docs/field.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/field.md) the scanners.

## Grok and regex

Most rules are written as grok or regex today. grippo runs each pattern on the cheapest tier that gives the same answer. The regex engine runs only for a pattern nothing cheaper can take. On our rule corpus, 2,415 of 2,445 grok patterns run on native steps. Of the other 30, 7 take the regex tier, 20 need backtracking and 3 don't build (6 Dec 2026).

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

*Figure 1. L4 Detail -- Where a pattern runs.* Up: [L3 Components -- grippo](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md).

- `strmatch` takes a regex or a glob, and answers one that is a byte, a literal or a fixed list of literals with a byte scan, a literal search or one literal-set automaton. No regex engine runs unless you ask for groups, and then only on a hit.
- `grok` lowers a grok pattern or a plain regex onto the `field` scanners. A pattern with no `%{...}` is a regex, and its named groups are the fields. `%{IPV4}`, `%{TIMESTAMP_ISO8601}`, `\d+`, `[^ ]+` and the rest each run on a scanner exact to the regex. `grok!` compiles a fixed pattern into calls to them when your crate builds, with the `macros` feature and `grippo-macros` added beside `grippo`.
- Anything else falls back to the regex engine, regex-automata, with the same answer. `tier()` and `Grok::explain()` say which tier a pattern landed on and why.

So porting a rule set needs no rewrite (though we do recommend you do that if you have time, it pays off).

Compiled stock grok patterns on our bench host (28 Nov 2026), against a DFA in front of PCRE2-JIT:

| Line | grippo | DFA + PCRE2-JIT | PCRE2-JIT alone |
| --- | --- | --- | --- |
| access log, hit | 326 ns | 621 ns | 253 ns |
| syslog, hit | 166 ns | 554 ns | 148 ns |
| access log, late miss | 118 ns | 178 ns | 3,758 ns |

PCRE2-JIT alone is quicker on a hit, but a line that fails late costs it 3.8 us, which is why it gets a DFA in front. Measure on your own lines before you plan capacity.

[docs/grok.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok.md) and [docs/strmatch.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md) have the detail. [docs/benchmarks.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/benchmarks.md) has the method, the misses and the firewall line.

## Formats and nesting

Stock parsers for syslog, CEF, LEEF, NDJSON, GELF, Splunk HEC, Beats, XML, CSV, key=value and logfmt, dissect, CRI, web access logs, URIs, query strings, Prometheus text and AWS load balancer, S3 and VPC flow logs, each behind a `format-*` feature. Each is a layer, and layers nest. A chain is written as `syslog > cef`: the syslog parser hands its message to the CEF parser without copying it, and both write fields to your sink. A value is copied only when it has to be unescaped. INI, YAML, TOML, HTTP, MessagePack, protobuf and OTLP run on maintained crates, because they don't need our speed. `.properties` and `.env` are a short line scan each. Decoders (base64, hex, gzip, zlib, zstd, snappy) are layers that hand on the bytes they decode: `ndjson > field("payload"):base64 > gzip > ndjson`.

```sh
cargo add grippo --features format-syslog,format-cef
```

```rust
use grippo::format::Formats;
use grippo::parse::{Fields, ParsePlan, ParseStatus};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plan = ParsePlan::from_chain("syslog > cef", &Formats::stock())?;
    let line =
        b"<13>Nov  6 08:01:02 fw01 CEF:0|Acme|Wall|1|100|blocked|7|src=10.1.2.3 act=deny";
    let mut out = Fields::new();
    let outcome = plan.parse(line, &mut out);
    assert_eq!((outcome.status(), outcome.layers()), (ParseStatus::Parsed, 2));
    let get = |n: &str| {
        out.get(n)
            .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
    };
    assert_eq!(get("hostname").as_deref(), Some("fw01"));
    assert_eq!(get("cef.device_vendor").as_deref(), Some("Acme"));
    assert_eq!(get("cef.act").as_deref(), Some("deny"));
    Ok(())
}
```

Build the plan once per source. The parsers you name are the ones that run, and a chain naming one your build left out fails when it compiles, with the feature to turn on. `all-formats` turns on every format and decoder. A chain whose last parser hands on a body, as `syslog` does its message, detects that body. Values are detected where a hop says so:

| Chain | What runs |
| --- | --- |
| `syslog` | syslog, then the message as CEF or JSON when it is one |
| `auto*` | Detect the record, then every body and value below it |
| `ndjson > field("event"):cef` | JSON, then the value it wrote as `event`, as CEF |

[docs/parse.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/parse.md) has chains and sinks, [docs/formats.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/formats.md) each format, and [docs/xml.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/xml.md) XML to JSON records as the bytes arrive.

## CEL filters

`expr` runs CEL filter expressions as grippo checks, with no CEL interpreter. The record can be raw JSON, a text line, or a parser chain's fields. The result is the one cel 0.16.1 gives, errors included: our tests run 4,096 generated filters through cel as well and compare.

```rust
use grippo::expr::{Outcome, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"event.dns.type == "query" || event.dns.type == "answer""#)?;
    assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
    Ok(())
}
```

Lowered filters run 48 to 158 times as fast as cel 0.16.1's interpreter on small records (6 Dec 2026). A filter outside the subset is refused when it compiles. [docs/expr.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/expr.md) has the subset and the figures. With the `expr-cel` feature, grippo runs a refused filter on cel-rust itself, so you don't need a second interpreter ([docs/cel-fallback.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/cel-fallback.md)).

## Scrub

`scrub` finds secrets, credentials and PII, and masks or hashes each. Secrets use gitleaks' rules plus your own, and credentials are found by field name and in `key=value` text. PII is email addresses, card numbers, IBANs and phone numbers (with `scrub-phone`), each confirmed by its own check such as Luhn. It works on any record grippo reads, through every stock layer or the one you scope it to, and writes each masked value back into its layer, escaped for that format. A find inside a decoded layer is an error.

You get the record back rewritten in place, or as a new copy when anything changed, and a report counting finds by rule that never holds a value. Build one `Scrubber` and share it across threads. [docs/scrub.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/scrub.md) has the rules, the scope and the report.

## Build it right or it runs slow

Add grippo to a default build and it runs slower than our figures. Cargo never applies a dependency's build config to your binary, so these go in YOUR workspace:

```toml
# .cargo/config.toml
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "target-cpu=x86-64-v3", "-C", "target-feature=+pclmulqdq"]

# Cargo.toml
[profile.release]
lto = "fat"
codegen-units = 1
```

- Without the CPU flags, sonic-rs and other crates in the tree fall back to plain loops, with no warning. aarch64 needs no flags.
- Then a profile-guided build (PGO), and BOLT on top. PGO alone took 8-28% off grok parsing. PGO and BOLT together took 300 JSON lines from 321 to 269 us (28 Nov 2026).
- v3 needs Haswell (2013), Excavator (2015) or newer. On an older CPU the binary crashes with SIGILL.

[docs/build-optimisation.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/build-optimisation.md) has the full recipe.

## Docs, help and licence

- API reference: <https://docs.rs/grippo>
- [docs/architecture.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md): the parts, the crates and how a record moves through them. [docs/upgrading.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md) has what changed in 0.5.
- [docs/record.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/record.md): the record a filter or scrub reads, from JSON, text, XML or parser fields.
- [docs/async.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/async.md): threads, tokio, what to share, and `grippo::tokio` for a big record or a build.
- [docs/testing.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/testing.md): the real-world corpus every test runs over, and how to add a source.

The default features are `strmatch` and `parse`, and [docs/feature-flags.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/feature-flags.md) lists the rest.

A bug or a question goes in an [issue](https://github.com/hyperi-io/grippo-rs/issues). [CONTRIBUTING.md](https://github.com/hyperi-io/grippo-rs/blob/main/CONTRIBUTING.md) has the commands that test a change. Security reports follow [SECURITY.md](https://github.com/hyperi-io/grippo-rs/blob/main/SECURITY.md).

[Apache-2.0](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE). Third-party attributions are in [NOTICE](https://github.com/hyperi-io/grippo-rs/blob/main/NOTICE).

---

"If you want to spot an at scale amateur, look for a grok or regex on the hot path" - this crate helps you solve that problem.

You need your grippo in the wet.
