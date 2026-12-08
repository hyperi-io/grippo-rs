# Where grippo came from

grippo is a consolidation and port of the parser optimisation code from several components of HyperI's [Data Fusion Engine](https://hyperi.io/data-fusion-engine/), most of it from dfe-transform-elastic, and of the lessons learned building it over three years. It is a standalone library with no dependency on that engine.

## The approach

The work started with the problem each rule needed to solve.

1. What is a rule trying to do? Look at the outcome. Almost every grok or regex, whatever the data, pulls out an address, a timestamp, a number or a run of text between two delimiters.
2. That's where the performance is. A small set of primitives lined up with those common patterns beats a general engine, because each primitive does one job and carries none of the engine's machinery.
3. So we built those primitives in native Rust and optimised them hard.
4. Then a regex and grok extractor that breaks a pattern down into those primitives, so existing rules run on them with no rewrite.
5. The primitives sit at different levels of abstraction, combination and cost: a byte scan, a literal set, a field scanner, a composed parser, and the regex engine as the fallback.
6. And every choice is CPU cost based. Each pattern reports the tier it runs on and what it costs, and a build can refuse anything slower than you allow.

[architecture.md](architecture.md) has how the parts fit, and [performance.md](performance.md) the measurements behind each decision.

## Built mostly by hand

The original work was mostly hand built, and that was deliberate. The LLM coding agents of the time kept pulling us back to the herd: towards how everyone else has done parsing, which is what their models were trained on. Doing something new meant fighting the agent on every change. Nuances and dependencies between the parts got lost, and things broke.

- To 2025: manual. LLM results weren't good enough.
- 2025 to 2026: AI assisted, but still mostly manual, for the same reason.

The design is mature and the pattern is clear in the code and the docs, so an agent has something solid to follow rather than its training.
