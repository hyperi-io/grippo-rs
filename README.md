# grippo

Grok, regex, CEL and scrubbing on optimised tuned typed primitives. Up to 5x faster on 8x less CPU than the stock Rust regex.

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
| Run a grok pattern | regex `captures` | 2.60 |
| Run a stock grok pattern (`^%{NAME}$`) | regex `captures` | 3.67 |
| Run a grok pattern | the `grok` crate | 20.3 |
| Run a stock grok pattern (`^%{NAME}$`) | the `grok` crate | 38.3 |
| Run a list of grok patterns | one regex a pattern | 2.29 |
| Match a regex | the regex crate | 1.75 |
| Find any of a word list | a regex alternation | 2.28 |
| Find any of a word list | aho-corasick | 1.90 |
| Parse a timestamp | jiff | 2.33 |
| Parse a timestamp | chrono | 3.49 |
| Read CSV | the csv crate | 5.26 |
| Read W3C log lines | the csv crate | 14.4 |
| Read an HTTP message | httparse | 1.18 |
| Read a user agent | ua-parser | 1.19 |
| Write parsed fields as JSON | serde_json `Value` built by hand | 3.51 |
| Split a stream into records | serde_json | 5.99 |
| Split a stream into records | rmp-serde | 2.83 |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | 1.96 |
| Pick the first of 986 CEL rules that matches | hand-written sonic-rs reads and a `HashMap` | 1.68 |
| Test an address against a list of networks | a hand-written matcher | 12.0 |
| Read a decimal number | `str::parse` | 1.73 |
| Read INI, TOML, MessagePack or protobuf | the crate grippo wraps for each | 1.00 to 1.03 |

N is the geometric mean, the fair average for ratios, of the other code's instructions over grippo's across a job's rows.

Counted on a bench host (an Intel Core i7-1355U, one core pinned), release build with fat LTO, `x86-64-v3` and PCLMULQDQ, no PGO or BOLT, 5 repeats, 17 Dec 2026, revision 937ba5777. [docs/performance.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/performance.md) has where grippo still loses and the how and why, [docs/benchmarks.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/benchmarks.md) the method and every row.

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

![L4 Detail -- Where a pattern runs. A pattern runs on the first tier that can answer it. One byte or a set of literals is a scan, with no engine. A grok or regex pattern that lowers runs on the field scanners, as native steps or generated code. Only a pattern neither can take falls back to the regex engine, and backtracking runs only when a build turns it on.](https://raw.githubusercontent.com/hyperi-io/grippo-rs/main/docs/img/where-a-pattern-runs-light.svg)

*Figure 1. L4 Detail -- Where a pattern runs.* Up: [L3 Components -- grippo](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md).

- `strmatch` takes a regex or a glob, and answers one that is a byte, a literal or a fixed list of literals with a byte scan, a literal search or one literal-set automaton. No regex engine runs unless you ask for groups, and then only on a hit.
- `grok` lowers a grok pattern or a plain regex onto the `field` scanners. A pattern with no `%{...}` is a regex, and its named groups are the fields. `%{IPV4}`, `%{TIMESTAMP_ISO8601}`, `\d+`, `[^ ]+` and the rest each run on a scanner exact to the regex. `grok!` compiles a fixed pattern into calls to them when your crate builds, with the `macros` feature and `grippo-macros` added beside `grippo`.
- Anything else falls back to the regex engine, regex-automata, with the same answer. `tier()` and `Grok::explain()` say which tier a pattern landed on and why.

So porting a rule set needs no rewrite (though we do recommend you do that if you have time, it pays off).

Compiled stock grok patterns ran 1.5 to 3.3 times as fast as a DFA in front of PCRE2-JIT on our access log and syslog lines (28 Nov 2026, [docs/benchmarks.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/benchmarks.md#compiled-stock-formats-against-pcre2-jit)).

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

Build the plan once per source. The parsers you name are the ones that run, and a chain naming one your build left out fails when it compiles, with the feature to turn on. `full` turns on every format and decoder. A chain whose last parser hands on a body, as `syslog` does its message, detects that body. Values are detected where a hop says so:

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

`scrub` finds secrets, credentials and PII, and masks or hashes each. Secrets use gitleaks' rules, grippo's own and yours, and credentials are found by field name and in `key=value` text. PII is email addresses, card numbers, IBANs and phone numbers (with `scrub-phone`), each confirmed by its own check such as Luhn. It works on any record grippo reads, through every stock layer or the one you scope it to, and writes each masked value back into its layer, escaped for that format. A find inside a decoded layer is an error.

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

Grok, the formats, CEL filters and scrub are all built from the same two primitives.

![L3 Components -- How grippo's parts build on each other. The field scanners and strmatch are the primitives. Grok lowers its patterns onto them, and the formats read values with the scanners. CEL filters work on the records the parsers read, and scrub works through their layers.](https://raw.githubusercontent.com/hyperi-io/grippo-rs/main/docs/img/grippo-parts-light.svg)

*Figure 2. L3 Components -- How grippo's parts build on each other. A grok parser can run as one hop of a format chain, and CEL filters and scrub call strmatch directly.* Up: top of grippo-rs.

- API reference: <https://docs.rs/grippo>
- [docs/architecture.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md): the parts, the crates and how a record moves through them. [docs/upgrading.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md) has what changed in 0.5.
- [docs/record.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/record.md): the record a filter or scrub reads, from JSON, text, XML or parser fields.
- [docs/async.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/async.md): threads, tokio, what to share, and `grippo::tokio` for a big record or a build.
- [docs/testing.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/testing.md): the real-world corpus every test runs over, and how to add a source.

The default features are `strmatch` and `parse`, and [docs/feature-flags.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/feature-flags.md) lists the rest.

A bug or a question goes in an [issue](https://github.com/hyperi-io/grippo-rs/issues). [CONTRIBUTING.md](https://github.com/hyperi-io/grippo-rs/blob/main/CONTRIBUTING.md) has the commands that test a change. Security reports follow [SECURITY.md](https://github.com/hyperi-io/grippo-rs/blob/main/SECURITY.md).

[Apache-2.0](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE). [NOTICE](https://github.com/hyperi-io/grippo-rs/blob/main/NOTICE) has the third-party notices, [LICENSES](https://github.com/hyperi-io/grippo-rs/tree/main/LICENSES) their licence texts, and [crates/grippo/LICENSES](https://github.com/hyperi-io/grippo-rs/tree/main/crates/grippo/LICENSES) the texts for the code the crate ships.

---

"If you want to spot an at scale amateur, look for a grok or regex on the hot path" - this crate helps you solve that problem.

You need your grippo in the wet.
