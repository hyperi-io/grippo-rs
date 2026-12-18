# Where grippo came from

grippo is built from a small set of typed primitives that each do one job: a byte scan, a literal set, a field scanner and a composed parser, with the regex engine as the fallback. The primitives are the parser optimisation code from several components of HyperI's [Data Fusion Engine](https://hyperi.io/data-fusion-engine/), most of it from [dfe-transform-elastic](https://github.com/hyperi-io/dfe-transform-elastic), consolidated and ported. grippo stands alone and has no dependency on that engine.

Most grok patterns and regexes, whatever the data, pull out an address, a timestamp, a number or a run of text between two delimiters. Primitives lined up with those patterns beat a general engine, because each one does one job and carries none of the engine's baggage. grippo breaks a regex or grok pattern down into primitives, which is called lowering it, so existing rules run on them with no rewrite. A pattern that doesn't lower runs on the regex engine.

A regex or glob reports its tier, the kind of engine it runs on, from a byte scan up to the backtracking engine. The tier ranks the worst case a hostile line can force, and `Grok::explain` says why a grok pattern stayed on the regex. A build can refuse a pattern on a slower tier than you allow, with `GrokBuilder::strict` or `StrMatcherBuilder::min_tier` and `OnBelowMin::Reject`. On x86_64, `cost::of` also gives a primitive's measured cost in ns.

See [how the parts fit](architecture.md).
