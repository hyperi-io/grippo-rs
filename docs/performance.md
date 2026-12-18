# Performance

grippo takes fewer instructions than the code you'd otherwise write or pull in on most jobs tested, from about 1.2 times fewer reading an HTTP message to about 38 times fewer running a stock grok pattern against the grok crate. The jobs where an alternative still wins are under [where alternatives win](#where-alternatives-win). Every figure is x86_64 and the [method](#method) says how each was counted. The README's [how fast table](../README.md#how-fast) is the headline and [benchmarks.md](benchmarks.md) has every row and the history of each result.

## How fast

Each row is how many times fewer instructions grippo takes than the alternative, as the geometric mean across the job's rows, counted on the tuned build without PGO or BOLT.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of grippo's gain on a log axis: grippo takes fewer instructions than the alternative on every job shown, from level on the wrapped INI, TOML, MessagePack and protobuf crates to about 38x on the grok crate" src="img/how-fast-light.svg">
</picture>

| Job | grippo uses |
| --- | --- |
| Grok patterns | about 3x less CPU than regex, 20x+ less than the grok crate |
| Regex and word lists | about 2x less CPU than regex and aho-corasick |
| Timestamps | 2-3x less CPU than jiff and chrono |
| Log formats and streams | up to 14x less CPU than csv and serde_json |
| CEL filters | about 2x less CPU than hand-written filter code |

<details>
<summary>All rows, largest first</summary>

| Job | Against | Fewer instructions |
| --- | --- | ---: |
| Run a stock grok pattern (`^%{NAME}$`) | the `grok` crate | 38.3x |
| Run a grok pattern | the `grok` crate | 20.3x |
| Read W3C log lines | the csv crate | 14.4x |
| Test an address against a list of networks | a hand-written matcher that parses CIDRs per call | 12.0x |
| Split a stream into records | serde_json | 6.0x |
| Read CSV | the csv crate | 5.3x |
| Run a stock grok pattern (`^%{NAME}$`) | regex `captures` | 3.7x |
| Write parsed fields as JSON | serde_json `Value` built by hand | 3.5x |
| Parse a timestamp | chrono | 3.5x |
| Split a stream into records | rmp-serde | 2.8x |
| Run a grok pattern | regex `captures` | 2.6x |
| Parse a timestamp | jiff | 2.3x |
| Run a list of grok patterns | one regex a pattern | 2.3x |
| Find any of a word list | a regex alternation | 2.3x |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | 2.0x |
| Find any of a word list | aho-corasick | 1.9x |
| Match a regex | the regex crate | 1.7x |
| Read a decimal number | `str::parse` | 1.7x |
| Pick a matching CEL rule (`first` and `matching`) | hand-written sonic-rs reads and a `HashMap` | 1.7x |
| Read a user agent | ua-parser | 1.2x |
| Read an HTTP message | httparse | 1.2x |
| Read INI, TOML, MessagePack or protobuf | the crate grippo wraps for each | about 1x |

</details>

Jobs where a hand-written loop does less work than grippo, such as framing one record at a time, average under 1x and aren't in the table. They're under [where alternatives win](#where-alternatives-win).

## Grok

A grok pattern takes about 2.6 times fewer instructions than the regex crate's `captures` and about 20 times fewer than the grok crate. A stock format in its anchored spelling (`^%{NAME}$`) runs as compiled code, and takes about 3.7 times fewer than `captures` and 38 times fewer than the grok crate ([the anchored rows](benchmarks.md#the-stock-spellings-anchored)).

On the anchored stock patterns, compiled grok takes less time on a hit than DFA plus PCRE2-JIT and more than PCRE2-JIT run alone, in ns a line on the bench host:

| Stock format | grippo [ns] | DFA plus PCRE2-JIT [ns] | PCRE2-JIT alone [ns] |
| --- | ---: | ---: | ---: |
| Syslog | 166 | 554 | 148 |
| Access log | 326 | 621 | 253 |
| Firewall deny | 491 | 652 | 226 |

PCRE2-JIT alone has no DFA in front, so it takes far longer than grippo to reject a line that fails late (3,758 ns against 118 on the access log). A grok miss makes no malloc, and a hit makes about one or none on an anchored rule.

A build trained on a sample of your own lines (profile-guided) takes 8 to 28% off a grok line, most on the step interpreter and least on compiled code. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt) and [the grok rows](benchmarks.md#compiled-stock-formats-against-pcre2-jit).

## Word lists

A literal set takes about 1.9 times fewer instructions than aho-corasick and 2.3 times fewer than a regex alternation. Once a set has searched 2 MiB, a miss on 64 words takes the same instructions (about 19K) in each of the six word orders tried, against 75K to 127K for the regex crate. Before that grippo searches in the order you wrote the words. Reuse a set across searches so it plans once.

More in [a literal set in any order](benchmarks.md#a-literal-set-in-any-order).

### Building on demand

On a cold 64 KiB search for 32 words, grippo takes about 2.2M instructions against aho-corasick's 2.7M, because it defers building the faster engine until the search repays it. Built up front it took 3.4M. A long search brings the build forward (once the savings reach an eighth of the build cost, the input still to search counts too), so a job that is short usually skips the build and one that is long pays it early. [The prices](benchmarks.md#building-on-demand) are in benchmarks.md.

## JSON

`json::Paths` reads a few named fields in no more instructions than the best sonic-rs read of the same fields, on every kind of record tested, and 2 to 6 times fewer on wide records. On 300 real NDJSON lines a line takes about 0.9 us (PGO and BOLT build). The parser walks a record once and writes each field as sonic-rs reaches it, with no value tree.

A record whose root never closes is rejected after one scan of its brackets. A 256-byte line cut short takes about 460 instructions against about 5,300 for sonic-rs alone, and a line that parses pays about 15 for the check.

More in [JSON, read once](benchmarks.md#json-read-once).

## XML

`xml::Paths` takes selected fields out of an XML document without building a tree. In the benchmark's three-field read an early read took about the same time at every document size from 500 B to 4 KB, and a read to the end took 28% less time than quick-xml's bare events at 4 KB (PGO and BOLT build). The `xml` parser reads a 1 KB document in about 2.3 us, 5.5 times less than `xml::to_json` followed by the JSON parser.

quick-xml's bare events write no fields, so a parse that writes them takes more than that floor at 1 KB. Both are built on a memchr scanner that skips UTF-8 checks, entity decoding and name comparisons. See [XML readers compared](benchmarks.md#xml-readers-compared).

## CEL filters

A filter on a CEL expression takes about 2 times fewer instructions than hand-written sonic-rs reads. A lowered string `==` takes about 1.5 times fewer instructions than a hand-written sonic-rs read and compare, and a little more time (10 to 20%). Against cel's interpreter, lowered filters run 48 to 158 times as fast on small records and 15 to 18 times on a large one (PGO and BOLT build).

A `ProgramSet` of 986 rules picks a match with about 1.7 times fewer instructions than a hand-written loop of two sonic-rs reads and a `HashMap` lookup, with `first` (stop at the first match) and `matching` (collect every match) each. It answers in under a microsecond a record where running the rules one by one takes about 70 us when the match comes last or never. Run in order, they take about 70 ns when the first rule matches, so keep rules in order if the first usually does. [Which expressions lower](expr.md) decides all of this.

More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

Name the parsers in `ParsePlan` when you know the input formats. A named hop adds about 30 ns to its parser and a second about 25 more. `auto` adds a signature pass (25 to 30 ns on a syslog line) and `auto*` looks at every value a parser writes (about 13 ns each), so keep it for nesting you don't know.

The detector rejects a 1 KB line nothing claims in about 100 ns, and takes the same with 16 grok formats registered when each pattern that can only match from the start anchors its marker there (PGO and BOLT build). More in [the driver](benchmarks.md#the-driver).

## Timestamps

On most timestamp formats grippo takes fewer instructions than jiff, chrono, time, speedate and httpdate. The widest leads are on common log timestamps, including ones that fail to parse, at about 6 times fewer. jiff takes fewer on numeric epochs: `parse_value` takes about 9% more on an integer epoch and 4% on a float, and the typed `TimeReader::read_number` about 3% more on an integer.

More in [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

CSV takes about 5 times fewer instructions than the csv crate and W3C log lines about 14 times fewer, with W3C level with a hand-written split. An HTTP message takes 1.2 times fewer than httparse. INI, TOML, MessagePack and protobuf stay within 3% of the crates they wrap. For logfmt see [CSV and logfmt against what a developer would write](benchmarks.md#csv-and-logfmt-against-what-a-developer-would-write).

The key=value parser takes multi-byte delimiters (`a::1 | b::2`) and a dedicated scan for one-byte ones. The syslog reader's Cisco forms are off by default. With `cisco: true`, Cisco-style headers without Cisco evidence take about 7% more instructions than a reader with no Cisco support.

More in [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

## Stream splits against hand-written code

In chunks of 320 records, `frame_each` (which hands each record to a closure rather than filling a `Vec`) takes 1.2 to 1.35 times fewer instructions than a hand-written loop for LF, NUL and checked octet-counted framing, and 3% fewer than a MessagePack marker walk. MessagePack through `frame`, which fills a `Vec`, takes more than the marker walk.

The JSON splits take about 6 times fewer instructions than serde_json, and MessagePack about 2.8 times fewer than rmp-serde.

One record at a time a hand loop does less, which is [under where alternatives win](#where-alternatives-win). More in [stream splits against hand-written code](benchmarks.md#stream-splits-against-hand-written-code).

## Against ripgrep

On lines already in memory, grippo parses an anchored pattern about 30 ns a line while `rg -c` takes 0.28 s to read the 207 MB file and count the matches. On an unanchored pattern the two are level in elapsed time. The work differs: grippo rejects an anchored line from its first few bytes and writes every field of a match, and rg runs the regex over the whole file. Both process the same 332,500 lines, warm in the page cache for `rg -c`, and `rg -c` gets the regex each grok pattern expands to:

| Pattern | Matches | grippo [s] | `rg -c` [s] |
| --- | ---: | ---: | ---: |
| Anchored timestamp, level, message | 2,000 | 0.010 | 0.28 |
| Unanchored syslog line | 13,440 | 0.097 | 0.09 to 0.11 |

More in [against ripgrep](benchmarks.md#against-ripgrep).

## Scrubbing

Scrubbing a 256-byte line takes about 2 us with nothing to redact and about 3 us with a token to redact. On real 600-byte lines every layer together takes about 10 us a line (PGO and BOLT build). A line costs more when keywords that trigger extra rule checks appear in it, even when there is nothing to redact.

More in [scrubbing a line](benchmarks.md#scrubbing-a-line).

## Whole workloads

In the syslog receiver scrubbing is about three quarters of the instructions and four fifths of the elapsed time. In the JSON loader, typing and building the row costs more than parsing it. Shares are of instructions unless a cell says time.

| Workload | What it does | What it shows |
| --- | --- | --- |
| [Loader](benchmarks.md#w1-a-loader) | JSON records to typed rows in a store | Typing the row costs more than parsing it |
| [Transform](benchmarks.md#w2-a-transform) | grok, gsub, convert, a date, two CEL filters | The steps cost twice the grok |
| [Receiver](benchmarks.md#w3-a-receiver) | syslog framed, parsed, matched, filtered, scrubbed | Scrubbing is most of a line |
| [Agent](benchmarks.md#w4-an-agent) | Windows event XML, twelve filters, a mask, a scrub | Walking the record costs most |
| [Hostile records](benchmarks.md#w5-hostile-records) | the worst JSON records in the corpus | `Fields` costs 4.3x a raw read of one value |
| [Binary records](benchmarks.md#w6-binary-records) | MessagePack and OTLP protobuf to typed rows | The typed row costs most |
| [Filter sets](benchmarks.md#w7-the-arms-the-placements-add-filters) | filters, first match, sizes, gzip, a compile | One `ProgramSet` against its rules run in turn |

More in [whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions).

## Metrics

If a grok pattern runs on `regex` when you expected native steps, `grippo_parse_tier_total{parser, tier}` (with the `metrics` feature) shows it. It counts each record by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. `Grok::explain` says why a pattern stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` is off by default. On a pattern with native steps it runs every `n`th line on the regex as well, and `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which is a bug to report. Each sampled line is timed both ways, and when the steps take more than twice the regex's time (averaged over 16 samples or more) the parser runs the regex first.

See the [driver's counters](parse.md) and the [matcher's](strmatch.md).

## Where alternatives win

An alternative still takes fewer instructions on cold regex builds, on framing one record at a time against a minimal hand loop, and on numeric epoch timestamps against jiff.

Regexes and word lists

- A single-use PCRE-style key=value regex on one firewall line takes about 1.7 times the regex crate's instructions, and its build alone about 1.9 times. A [dense build](benchmarks.md#building-on-demand) waits for the search to repay it.
- A handful of regex and word-list rows trail the regex crate by about 2% or less, inside the noise of the two arms.

Formats and streams

- One record at a time through `frame_each`, grippo takes about 1.3 to 1.4 times the instructions of a hand-written LF, NUL or checked octet-counting loop, and about 1.7 times a MessagePack marker walk. The LF and NUL loops skip grippo's cap, `\r` and byte order mark checks, and the marker walk checks nothing.
- A device read takes about 5% more instructions than ua-parser.
- W3C against a hand-written split takes about 5% more cycles and 4% fewer instructions. Protobuf against prost-reflect takes about 4% more cycles and 1% fewer instructions.

Timestamps

- `parse_value` takes about 9% more instructions than jiff on an integer epoch and 4% more on a float. The typed `TimeReader::read_number` takes about 3% more than jiff on an integer.

Elapsed time can rank differently from instructions on short inputs. The time comparisons are in [timestamps against the crates](benchmarks.md#timestamps-against-the-crates), [grok against PCRE2-JIT](benchmarks.md#grok-against-pcre2-jit), [the crates on hits and misses](benchmarks.md#the-crates-on-hits-and-misses) and [XML readers compared](benchmarks.md#xml-readers-compared).

## How grippo gets there

grippo breaks a regex or grok pattern into typed primitives, one per sub-pattern, so a timestamp or IP check can stop at the end of its field however long the line is. The ideas below are used everywhere they fit:

- Try the cheap thing first. A grok parser runs its steps from the start of the line before the DFA.
- Compile what you can. `grok!` and the stock formats write each pattern as straight-line Rust at build time. An anchored syslog hit takes about an eighth of the instructions of the regex crate reusing its capture locations.
- Read once. JSON and XML are walked once and each field written as it's reached, with no value tree and no second parse.
- Read wide. Strings, brackets, class runs and digits are read 8, 16, 32 or 64 bytes a step.
- Allocate nothing on a miss. A grok miss makes no malloc.
- Pay for a plan only once it pays back. A literal set plans the bucket order of its Teddy search after 32 KiB of search, and a single search that spans 32 KiB plans after a 4 KiB probe so a match near the start never pays for it.

See [every technique](benchmarks.md#techniques) with the code it replaced and its measured gain.

## Method

### Where the numbers come from

Every figure is x86_64. There's no arm64 bench host so there's no arm64 column. The NEON paths run their tests under emulation and nothing more.

The How fast table is one run of `scripts/how_fast.py`: every pair of arms built once and counted together on one pinned core of an Intel Core i7-1255U bench host, 5 repeats, so its rows agree with each other. The build is the release profile with fat LTO, one codegen unit and `-C target-cpu=x86-64-v3` with PCLMULQDQ, which we call the [tuned build](build-optimisation.md). The allocator is glibc malloc with `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`, because without it an allocation-heavy count moves about 3% from one process to the next ([why](benchmarks.md#why-a-count-moves-between-runs)).

Every other figure comes from the run behind the section it links, and [benchmarks.md](benchmarks.md) gives that run's host, build and date. A figure from a PGO or BOLT build says so. grippo is a library so your binary's build decides how fast it runs.

We keep three kinds of bench, and a number is never set against one of another kind, tool or build.

| Kind | Counts | Run with | Used for |
| --- | --- | --- | --- |
| W benches | `instructions:u` an operation, and CPU time | `cargo bench -p grippo-bench --bench instr` | Whether a change ships |
| Micro benches | `instructions:u` a call, start-up removed | `scripts/bench_optimised.py` | One primitive against its alternative |
| Criterion | ns a call | `cargo bench --bench <name>` | Older sections of [benchmarks.md](benchmarks.md) |

A micro bench takes the slope between two run lengths so start-up drops out. Instructions rather than time because identical source compiled twice has moved up to 13% in time and 11.5% in instructions a call on a small function, and between runs of one binary a count repeats to 0.01%. So instructions gate a change and CPU time checks the count didn't miss something such as SIMD width, cache misses or a syscall.

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work, setup stayed out of the count and the CPU stayed pinned and quiet.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

### How to run them

```sh
hyperi-ci bench install-runner                                # the gungraun-runner Cargo.lock resolves to
cargo bench -p grippo-bench --bench instr -- --default-tool=perf   # the W benches
python3 scripts/bench_optimised.py instr_strmatch --instructions --side --pin 0 --features strmatch
python3 scripts/bench_optimised.py instr_strmatch --instructions --base REV --features strmatch   # your tree against a revision
cargo bench --bench vs_crates --features grok --no-run         # then scripts/bench_vs_crates.py --exe <path cargo prints> --pin 0 --warmup 45
python3 scripts/how_fast.py --out how_fast.tsv                 # the How fast table's run
python3 scripts/how_fast.py --readme how_fast.tsv --chart docs/img   # print the table, write the chart
```

`--base REV` builds REV and your tree in one worktree, because the same code built in another directory doesn't count the same. On a hybrid CPU pin it with `--pin`.

See the [release comparison](success-table.md) for how this release moved against the last.
