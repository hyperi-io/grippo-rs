# grippo

Drop-in grok and regex, plus CEL and scrubbing, on optimised tuned typed primitives. Up to 5x faster on 8x less CPU than the stock Rust regex.

<!-- BADGES:START -->
[![Build Status](https://github.com/hyperi-io/grippo-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/grippo-rs/actions)
[![Crates.io](https://img.shields.io/crates/v/grippo?logo=rust)](https://crates.io/crates/grippo)
[![Licence](https://img.shields.io/github/license/hyperi-io/grippo-rs)](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE)
[![Rust Version](https://img.shields.io/crates/msrv/grippo?logo=rust)](https://github.com/hyperi-io/grippo-rs/blob/main/Cargo.toml)
<!-- BADGES:END -->

grippo parses, filters and scrubs logs and events.

Using the regex or grok crate already? Change the import and keep the rest of your code.

```rust
use grippo::regex::Regex; // was regex::Regex
use grippo::grok_crate::Grok; // was grok::Grok
```

```sh
cargo add grippo --features grok,regex
```

Or start on grippo's own API:

```rust
use grippo::grok::Grok;
use grippo::parse::{Fields, Parser};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let grok = Grok::builder("sshd").pattern("from %{IPV4:ip} port %{INT:port}").build()?;
    let mut out = Fields::new();
    grok.parse(b"Accepted password for root from 10.1.2.3 port 22", &mut out)?;
    assert_eq!(out.get("ip").unwrap().bytes, b"10.1.2.3".as_slice());
    assert_eq!(out.get("port").unwrap().bytes, b"22".as_slice());
    Ok(())
}
```

Saved you some time and CPU? [Star it on GitHub](https://github.com/hyperi-io/grippo-rs).

## How fast

| Job | grippo runs |
| --- | --- |
| Grok patterns | Up to 16x faster on 10x less CPU than regex, and up to 8x faster on 5x less CPU than the grok crate |
| Timestamps | Up to 5x faster on 5x less CPU than jiff, and up to 7x faster on 5x less CPU than chrono |
| Log formats and streams | Up to 14x faster on 17x less CPU than serde_json, and up to 7x faster on 7x less CPU than sonic-rs |
| CEL filters | Up to 4x faster on 3x less CPU than the cel crate's interpreter |

See [the full benchmarks and how we ran them](https://github.com/hyperi-io/grippo-rs/blob/main/docs/performance.md).

## Optimised Primitives

grippo is built from optimised tuned typed primitives, one per sub-pattern: a literal, an IPv4 address, a timestamp. Each does one job and carries none of a general engine's baggage. Every matcher reports its [tier](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md#tiers) and cost. You can set a floor so a rule below it warns or fails when it loads.

[Compose](https://github.com/hyperi-io/grippo-rs/blob/main/docs/compose.md) joins the [field scanners](https://github.com/hyperi-io/grippo-rs/blob/main/docs/field.md) into a parser with no pattern text.

## Grok and regex

Your grok and regex rules run on grippo with no rewrite. Each runs on [the cheapest tier](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md) that gives the same answer. [99% of common grok patterns](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok.md) run on primitives. For a new format, [build on the primitives](https://github.com/hyperi-io/grippo-rs/blob/main/docs/compose.md) directly.

## Formats and nesting

grippo reads [syslog, CEF, LEEF, NDJSON, XML, CSV, key=value, container, web access and AWS logs](https://github.com/hyperi-io/grippo-rs/blob/main/docs/formats.md). Each sits behind its own `format-*` feature. A chain reads a log wrapped inside another in one pass, outermost first. Here a CEF event arrives inside a syslog line:

```rust
use grippo::format::Formats;
use grippo::parse::{Fields, ParsePlan};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plan = ParsePlan::from_chain("syslog > cef", &Formats::stock())?;
    let line = b"<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob";
    let mut out = Fields::new();
    plan.parse(line, &mut out);
    assert_eq!(out.get("hostname").unwrap().bytes, b"fw01".as_slice());
    assert_eq!(out.get("cef.suser").unwrap().bytes, b"bob".as_slice());
    Ok(())
}
```

[Chains go deeper](https://github.com/hyperi-io/grippo-rs/blob/main/docs/parse.md#decoding-layers). `ndjson > field("payload"):base64 > gzip > ndjson` opens a JSON event whose payload is gzipped JSON in base64.

## CEL filters

[CEL](https://cel.dev) is an expression language for filters you keep in config, not code: `action == "denied" && port < 1024`.

`expr` runs [CEL filters](https://github.com/hyperi-io/grippo-rs/blob/main/docs/expr.md) on your records. The grippo implementation gives the same results as the cel crate. Up to 4x faster on 3x less CPU than the cel crate's interpreter.

```rust
use grippo::expr::{Outcome, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"event.dns.type == "answer""#)?;
    assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
    Ok(())
}
```

## Scrub

`scrub` finds [secrets, credentials and PII](https://github.com/hyperi-io/grippo-rs/blob/main/docs/scrub.md) on any layer grippo reads (JSON or not) and masks or hashes each. It returns the record rewritten and a report of finds by rule that never holds a value.

## Build it right or it runs slow

A default build runs slower than our figures. Set `target-cpu=x86-64-v3` with PCLMULQDQ and fat LTO in YOUR workspace. Then add PGO and BOLT. Every step is in [the build recipe](https://github.com/hyperi-io/grippo-rs/blob/main/docs/build-optimisation.md).

## Docs and help

Grok, the formats, CEL filters and scrub are all built from the same two primitives.

![L3 Components -- How grippo's parts build on each other. Strmatch and the field scanners are the primitives. Grok lowers its patterns onto both, and the formats read values with the scanners. Both parsers fill the record that CEL filters and scrub read.](https://raw.githubusercontent.com/hyperi-io/grippo-rs/main/docs/img/grippo-parts-light.svg)

*Figure 1. L3 Components -- How grippo's parts build on each other. CEL filters and scrub call `strmatch` too.* Up: top of grippo-rs.

- [The API reference](https://docs.rs/grippo).
- What the one-line swap gains and leaves out for [regex](https://github.com/hyperi-io/grippo-rs/blob/main/docs/regex.md) and [grok](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok-crate.md).
- [How the parts and crates fit together](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md) and how a record moves through them.
- [What changed between releases](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md).
- [The record](https://github.com/hyperi-io/grippo-rs/blob/main/docs/record.md) a filter or scrub reads, from JSON, text, XML or parser fields.
- What to share across [threads and tokio](https://github.com/hyperi-io/grippo-rs/blob/main/docs/async.md) and when to use `grippo::tokio`.
- [The real-world corpus](https://github.com/hyperi-io/grippo-rs/blob/main/docs/testing.md) every test runs over and how to add a source.

The default features are `strmatch` and `parse`. [Every feature](https://github.com/hyperi-io/grippo-rs/blob/main/docs/feature-flags.md) is listed with what it adds.

A bug or a question goes in an [issue](https://github.com/hyperi-io/grippo-rs/issues). To test a change, follow [the contributing guide](https://github.com/hyperi-io/grippo-rs/blob/main/CONTRIBUTING.md). Report a security problem through [the security policy](https://github.com/hyperi-io/grippo-rs/blob/main/SECURITY.md).

Extracted and ported from HyperI's [dfe-transform-elastic](https://github.com/hyperi-io/dfe-transform-elastic) and the other DFE components ([origins](https://github.com/hyperi-io/grippo-rs/blob/main/docs/origins.md)).

grippo is [Apache-2.0](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE). The repo holds [the third-party notices](https://github.com/hyperi-io/grippo-rs/blob/main/NOTICE), [their licence texts](https://github.com/hyperi-io/grippo-rs/tree/main/LICENSES) and [the texts for the code the crate ships](https://github.com/hyperi-io/grippo-rs/tree/main/crates/grippo/LICENSES).

---

"If you want to spot an at-scale amateur, look for a grok or regex on the hot path" - this crate helps you solve that problem.

You need your grippo in the wet.
