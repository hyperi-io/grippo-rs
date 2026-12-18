# Where grippo came from

grippo is a consolidation and port of the parser optimisation code from several components of HyperI's [Data Fusion Engine](https://hyperi.io/data-fusion-engine/), most of it from [dfe-transform-elastic](https://github.com/hyperi-io/dfe-transform-elastic). It holds three years of lessons from building that code, and has no dependency on that engine.

## The approach

grippo runs a rule on primitives that each do one job, and falls back to a general engine only when it must. The work went in this order.

1. What is a rule trying to do? Look at the outcome. Almost every grok or regex, whatever the data, pulls out an address, a timestamp, a number or a run of text between two delimiters.
2. That's where the performance is. A small set of primitives lined up with those common patterns beats a general engine, because each primitive does one job and carries none of the engine's baggage.
3. So we built those primitives in native Rust and optimised them hard.
4. Then we built a regex and grok extractor that breaks a pattern down into those primitives, so existing rules run on them with no rewrite.
5. The primitives sit at different levels of abstraction, combination and cost: a byte scan, a literal set, a field scanner, a composed parser, and the regex engine as the fallback.
6. Every choice is CPU cost based. Each pattern reports the tier it runs on and what it costs, and a build can refuse anything slower than you allow.

See [how the parts fit](architecture.md) and [the measurements behind each decision](benchmarks.md).
