# grippo

Grok, regex, CEL and scrubbing on optimised tuned typed primitives. Up to 5x faster on 8x less CPU than the stock Rust regex.

<!-- BADGES:START -->
[![Build Status](https://github.com/hyperi-io/grippo-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/grippo-rs/actions)
[![Crates.io](https://img.shields.io/crates/v/grippo?logo=rust)](https://crates.io/crates/grippo)
[![Rust Version](https://img.shields.io/crates/msrv/grippo?logo=rust)](https://github.com/hyperi-io/grippo-rs/blob/main/Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://www.apache.org/licenses/LICENSE-2.0)
<!-- BADGES:END -->

grippo is a Rust library that parses, filters and scrubs logs and events.

```sh
cargo add grippo --features grok
```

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

## How fast

| Job | grippo uses |
| --- | --- |
| Grok patterns | about 3x less CPU than regex, 20x+ less than the grok crate |
| Regex and word lists | about 2x less CPU than regex and aho-corasick |
| Timestamps | 2-3x less CPU than jiff and chrono |
| Log formats and streams | up to 14x less CPU than csv and serde_json |
| CEL filters | about 2x less CPU than hand-written filter code |

Every job, the figures and the method: [docs/performance.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/performance.md).

## Optimised Primitives

grippo is built from optimised tuned typed primitives, one per sub-pattern: a literal, an IPv4 address, a timestamp. Each does one job and carries none of a general engine's baggage. Every matcher reports its tier and cost, and a build can reject a rule that would run slow, so it fails when it loads, not in production.

[docs/compose.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/compose.md) joins them into a parser with no pattern text, and [docs/field.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/field.md) has the scanners.

## Grok and regex

Your grok and regex rules run on grippo with no rewrite. Each runs the cheapest way that gives the same answer. On our rule corpus, 99% of grok patterns run on primitives (6 Dec 2026).

[docs/grok.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok.md) and [docs/strmatch.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md) have the detail.

## Formats and nesting

grippo reads syslog, CEF, LEEF, NDJSON, XML, CSV, key=value, container, web access and AWS logs, each behind a `format-*` feature. Formats nest: `syslog > cef` hands the syslog message to the CEF parser without a copy.

[docs/parse.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/parse.md) has chains and sinks, and [docs/formats.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/formats.md) every format.

## CEL filters

`expr` runs CEL filters on your records. It gives the same answers as the cel crate and runs about 50 to 160 times as fast on small records (6 Dec 2026).

```rust
use grippo::expr::{Outcome, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"event.dns.type == "answer""#)?;
    assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
    Ok(())
}
```

[docs/expr.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/expr.md) has the subset and the figures.

## Scrub

`scrub` finds secrets, credentials and PII on any layer grippo reads (JSON or not) and masks or hashes each. It returns the record rewritten and a report of finds by rule that never holds a value. [docs/scrub.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/scrub.md) has the rules and the scope.

## Build it right or it runs slow

A default build runs slower than our figures. Set `target-cpu=x86-64-v3` with PCLMULQDQ and fat LTO in YOUR workspace, then add PGO and BOLT: [docs/build-optimisation.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/build-optimisation.md) has the recipe.

## Docs, help and licence

Grok, the formats, CEL filters and scrub are all built from the same two primitives.

![L3 Components -- How grippo's parts build on each other. The field scanners and strmatch are the primitives. Grok lowers its patterns onto them, and the formats read values with the scanners. CEL filters work on the records the parsers read, and scrub works through their layers.](https://raw.githubusercontent.com/hyperi-io/grippo-rs/main/docs/img/grippo-parts-light.svg)

*Figure 1. L3 Components -- How grippo's parts build on each other. A grok parser can run as one hop of a format chain, and CEL filters and scrub call strmatch directly.* Up: top of grippo-rs.

- API reference: <https://docs.rs/grippo>
- [docs/architecture.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md): the parts, the crates and how a record moves through them. [docs/upgrading.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md) has what changed in 0.5.
- [docs/record.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/record.md): the record a filter or scrub reads, from JSON, text, XML or parser fields.
- [docs/async.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/async.md): threads, tokio, what to share, and `grippo::tokio` for a big record or a build.
- [docs/testing.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/testing.md): the real-world corpus every test runs over, and how to add a source.

The default features are `strmatch` and `parse`, and [docs/feature-flags.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/feature-flags.md) lists the rest.

A bug or a question goes in an [issue](https://github.com/hyperi-io/grippo-rs/issues). [CONTRIBUTING.md](https://github.com/hyperi-io/grippo-rs/blob/main/CONTRIBUTING.md) has the commands that test a change. Security reports follow [SECURITY.md](https://github.com/hyperi-io/grippo-rs/blob/main/SECURITY.md).

Ported from HyperI's [dfe-transform-elastic](https://github.com/hyperi-io/dfe-transform-elastic) and the other dfe components ([origins](https://github.com/hyperi-io/grippo-rs/blob/main/docs/origins.md)).

[Apache-2.0](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE). [NOTICE](https://github.com/hyperi-io/grippo-rs/blob/main/NOTICE) has the third-party notices, [LICENSES](https://github.com/hyperi-io/grippo-rs/tree/main/LICENSES) their licence texts, and [crates/grippo/LICENSES](https://github.com/hyperi-io/grippo-rs/tree/main/crates/grippo/LICENSES) the texts for the code the crate ships.

---

"If you want to spot an at scale amateur, look for a grok or regex on the hot path" - this crate helps you solve that problem.

You need your grippo in the wet.
