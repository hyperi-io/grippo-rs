# Performance

How fast grippo is on each job against what you'd use without it, and the conditions each figure was counted under. The README's [how fast table](../README.md#how-fast) is the headline and this page has the figures behind it. The method and the history of every result are in [benchmarks.md](benchmarks.md). [The release comparison](success-table.md#050-against-040) has every row against the previous release.

## How fast

The README's five jobs are below, and the 22 rows behind them give fewer instructions as the geometric mean (the fair average for ratios) of the other code's instructions over grippo's across a job's rows, on the tuned build without PGO or BOLT.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of grippo's gain on 22 rows on a log axis: grippo takes fewer instructions than the alternative on every job shown, from level on the wrapped INI, TOML, MessagePack and protobuf crates to about 38x on the grok crate" src="img/how-fast-light.svg">
</picture>

| Job | grippo uses |
| --- | --- |
| Grok patterns | about 3x less CPU than regex, 20x+ less than the grok crate |
| Regex and word lists | about 2x less CPU than regex and aho-corasick |
| Timestamps | 2-3x less CPU than jiff and chrono |
| Log formats and streams | up to 14x less CPU than csv and serde_json |
| CEL filters | about 2x less CPU than hand-written filter code |

<details>
<summary>All 22 rows, largest first</summary>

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

Three jobs average under 1x and are left out: LF and NUL framing and checked octet counting against hand-written loops (0.98 each), and a MessagePack split against a hand-written marker walk (0.77). Those loops do less work than grippo does. They're under [where alternatives win](#where-alternatives-win).

## Grok

Compiled grok beats DFA plus PCRE2-JIT on a hit in all three stock formats, in ns a line on the bench host (tuned build):

| Stock format | grippo | DFA plus PCRE2-JIT |
| --- | ---: | ---: |
| Access log | 326 | 621 |
| Syslog | 166 | 554 |
| Firewall deny | 491 | 652 |

An access-log line through grok takes 373 ns at 1 KB. A grok miss makes no malloc and a hit makes about one. The regex crate's `captures` makes one a call and the grok crate three to four.

A character-class run goes through a 256-entry table below 16 bytes and vector steps from 16 up. A 1 KB `NOTSPACE` run takes 33 ns (PGO and BOLT build).

A build trained on half of each reference line set and timed on the other half took 8 to 28% off a grok line. The gain was largest on the step interpreter and smallest on compiled code. BOLT on top wasn't measured. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt).

More in [grok against PCRE2-JIT](benchmarks.md#grok-against-pcre2-jit).

## Word lists

A literal set searches in the same instructions in any order. A 64-word miss takes 19,262 instructions in each of six orders (given, reversed, sorted and three shuffles), after the set has searched 2 MiB. The regex crate takes 74,797 to 127,430. grippo picks the order once a set has searched 32 KiB and refines it after 1 MiB. The build costs 2.6 to 4.6% more than with no planner.

Where matches sit a few bytes apart, an iterator over a set of more than 16 patterns walks aho-corasick's DFA and hands back to Teddy (aho-corasick's SIMD matcher for small word sets) where the DFA sits in its start state. A hit on 32 words takes 79,851 instructions an iteration, under aho-corasick's default 119,511.

More in [a literal set in any order](benchmarks.md#a-literal-set-in-any-order).

### Building on demand

A faster engine is built only once the search repays it, so a short job never pays the build. A cold 32-word job at 64 KiB takes 2.22M instructions against aho-corasick's 2.68M. Built up front it took 3.41M.

Each engine counts the instructions its searches would have saved and builds once they cover its build. Once the count reaches an eighth of the build, the haystack a search has left counts too, so one long search builds early. A dense build that holds no more heap than the lazy regex is never bought. [The prices](benchmarks.md#building-on-demand) are fitted to the sshd words and the PCRE kv regex.

## JSON

On 300 real NDJSON lines a pass takes 268.5 us, 895 ns a line (PGO and BOLT, Criterion). The parser walks a record once and writes each field as sonic-rs reaches it, with no value tree. A flat 64-byte line costs 11 ns more on that build.

A record whose root never closes is rejected after one scan of its brackets. A 256 B line cut short takes 458 instructions. A line that parses pays 13 to 16 more.

`json::Paths` reads a few named fields. Every row is at or under the best sonic-rs row checked. On a small record one field takes 893 instructions against 920 and four take 2,261 against 3,214 for a `Value` read. The wide rows are 2 to 6 times under. Nested reads are 5% to 69% under.

More in [JSON, read once](benchmarks.md#json-read-once).

## XML

The `xml` parser reads a 1 KB document in about 2.3 us at about 445 MB a second. That's 5.5 times less than `xml::to_json` and then the JSON parser. `xml::Paths` reads three fields and stops, and an early read costs the same at every size. A read to the end takes 28% less time than quick-xml's bare events (605 against 835 us a pass of 100 documents at 4 KB). It's built on a memchr scanner that's 2.2 to 2.6 times as fast as quick-xml at every size. These figures are from a PGO and BOLT build.

More in [XML, read once](benchmarks.md#xml-read-once).

## CEL filters

Lowered filters (CEL expressions compiled to native checks) run 48 to 158 times as fast as cel's interpreter on small records and 15 to 18 times on a large one. 986 filters as one `ProgramSet` answer in 623 to 647 ns a record. Run one by one they take 67 to 73 us when the match comes last or never. These timings are from a PGO and BOLT build.

In instructions, `first` picks the first matching rule of 986 with 1.71 times fewer than a hand-written loop of two sonic-rs reads and a `HashMap` lookup, and `matching` with 1.65 times fewer. A filter on a CEL expression takes 1.96 times fewer than hand-written sonic-rs reads.

More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

A named parser hop adds about 30 ns to its parser and a second about 25 more, so name the parsers on a hot path. `ParsePlan` runs the chain. `auto` adds one signature pass (25 to 30 ns on a syslog line). `auto*` looks at every value a parser writes, about 13 ns each, so keep it for nesting you don't know.

The detector tests the start of a line against the anchored markers first. A 1 KB line nothing claims takes 95.7 ns, and the same with 16 grok formats registered once a pattern that can only match from the start anchors its marker there. With the prefilter off the mixed stream takes 1,081 ns against 926. These figures are from a PGO and BOLT build.

More in [the driver](benchmarks.md#the-driver).

## Timestamps

grippo takes the fewest instructions on 24 of the 39 timestamp sets that have an alternative among jiff, chrono, time, speedate and httpdate, and ties on 3. Each set takes the quicker of grippo's `parse_value`, `TimeReader::read_value` and text-reader arms. The widest leads are `invalid_clf` (203 against 1,379), `clf` (254 against 1,490) and `invalid_syslog` (174 against 987).

jiff takes fewer on the other 12, all of them integer epoch rows. The count rows are within 4 instructions (`epoch_int` 72 against 69) and the seven held sets are 7 to 12 behind. The typed entry, `TimeReader::read_number`, is benched on its own and isn't in that count. It takes 71 instructions on `epoch_int` against jiff's 69.

More in [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

On HTTP headers without a body, grippo takes 1.18 times fewer instructions than httparse. INI, TOML, MessagePack and protobuf take 1.00 to 1.03 times fewer than the crates they wrap, and CSV 5.26 times fewer than the csv crate. W3C has no crate. It runs 14.4 times under the csv crate and 1.04 times under a hand-written split.

logfmt takes about a quarter fewer instructions than a split that writes the same fields. It has no row in the table above ([why](benchmarks.md#against-what-youd-otherwise-use-job-by-job)).

The key=value parser takes multi-byte delimiters (`a::1 | b::2`). Most bytes cost one table lookup. The dedicated scan for one-byte delimiters, which nearly every source uses, runs misses 28 to 31% faster than the one-byte-only parser it grew from, and hits stay within 7% of it. The syslog reader's Cisco forms are off by default. With `cisco: true`, Cisco-style headers without Cisco evidence take 7.1% more instructions and the Cisco forms take 48% more.

More in [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

## Stream splits against hand-written code

A stream plan that holds nothing between inputs runs a stateless kernel over the next one. LF and NUL find their delimiters 64 bytes a step and octet counting reads each count in place. In chunks of 320 records, LF and NUL framing through `frame_each` takes fewer instructions than a hand-written `memchr` loop, and octet counting takes about 1.1 times its digit parse.

The JSON splits take 5.4 times fewer instructions than serde_json for `concat` and 11 times for `array` in chunks. A Docker json-file log line (a JSON object whose `log` string holds the container's output) takes 3,547.5 instructions a record. That's 4.6 times under sonic-rs `get_many` and 7.3 times under its struct read.

MessagePack splits take 2.83 times fewer instructions than rmp-serde on average. In chunks of 320 records the split takes fewer instructions than a hand-written marker walk that checks nothing. A record a call it takes 1.7 times the marker walk.

More in [stream splits against hand-written code](benchmarks.md#stream-splits-against-hand-written-code).

## Against ripgrep

grippo parses the lines held in memory and `rg -c` reads the 207 MB file, finds the line ends and counts matches. The two do different work. grippo rejects an anchored line from its first few bytes and writes every field of a match. rg runs the regex over the whole file. Both read the same 332,500 lines, warm in the page cache, and `rg -c` gets the regex each grok pattern expands to:

| Pattern | Matches | grippo [s] | `rg -c` [s] |
| --- | ---: | ---: | ---: |
| Anchored timestamp, level, message | 2,000 | 0.010 | 0.28 |
| Unanchored syslog line | 13,440 | 0.097 | 0.09 to 0.11 |

grippo takes 30 ns a line on the anchored pattern and 291 ns on the unanchored one.

More in [against ripgrep](benchmarks.md#against-ripgrep).

## Scrubbing

A 256-byte line costs 1.83 us with no rule's keyword in it and 2.86 us with a token to redact. A line costs less when fewer rules' keywords appear in it. On 16,834 real lines (623 bytes on average) every layer together takes 10.0 us a line. Of that the secret rules take about 3.1 us, the text layer 2.5 and the PII checks 4.4. These figures are from a PGO and BOLT build.

More in [scrubbing a line](benchmarks.md#scrubbing-a-line).

## Whole workloads

The `instr` bench counts the instructions of a whole application step on corpus data, so a change that moves cost between stages shows. Shares are of instructions unless the cell says time.

| Workload | What it is | Where cost sits |
| --- | --- | --- |
| [W1, a loader](benchmarks.md#w1-a-loader) | JSON records to typed rows in a store | Typing the row costs more than parsing it |
| [W2, a transform](benchmarks.md#w2-a-transform) | grok, gsub, convert, a date, two CEL filters | The steps cost twice the grok |
| [W3, a receiver](benchmarks.md#w3-a-receiver) | syslog framed, parsed, matched, filtered, scrubbed | Scrubbing is 74% of a line and 81% of time |
| [W4, an agent](benchmarks.md#w4-an-agent) | Windows event XML, twelve filters, a mask, a scrub | The walk of the record, not the rules |
| [W5, hostile records](benchmarks.md#w5-hostile-records) | the worst JSON records in the corpus | One wide-record value through `Fields` costs 4.3x a raw read |
| [W6, binary records](benchmarks.md#w6-binary-records) | MessagePack and OTLP protobuf to typed rows | The typed row |
| [W7, foundation arms](benchmarks.md#w7-the-arms-the-placements-add-filters) | filter sets, first match, sizes, gzip, a compile | One `ProgramSet` against its rules in turn |

More in [whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions).

## Metrics

With the `metrics` feature, `grippo_parse_tier_total{parser, tier}` counts each record a grok parser handled, by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. A pattern you expected to be native that shows up under `regex` is the one to look at. `Grok::explain` says why it stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` is off by default. Switched on, it runs every `n`th line on the regex as well as the steps, and `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which should never happen. Each sampled line is timed both ways. When the steps take more than twice the regex's time (averaged over 16 samples or more) the parser runs the regex first. The price (the cost estimate `Grok::explain` gives from a pattern's steps) can't see a line that hands over to the regex, and the shadow can.

See the [driver's counters](parse.md) and the [matcher's](strmatch.md).

## Where alternatives win

A row where the alternative takes fewer instructions or less time than grippo is a grippo problem to fix. About 50 of the roughly 1,800 rows counted are behind the alternative, most of them timestamp rows. [The success table](success-table.md) lists them. Figures are instructions unless a line says time.

Regexes and word lists

- A cold PCRE kv regex on one firewall line takes 1.72 times the regex crate's instructions (763K against 443K), and its build alone 1.93 times. A [dense build](benchmarks.md#building-on-demand) waits for the search to repay it.
- Six more rows trail the regex crate by 0.1% to 2.1%, among them a 32-word set then `=\d+` and a 2-word case-insensitive miss. Under 1% is inside the noise.
- A device read takes 4.7% more instructions than ua-parser.

Timestamps

- Counting each grippo arm, 43 rows are behind jiff. 33 are epoch rows, 1.1% to 15.4% behind, and 10 are held-integer rows, 17.5% to 34.6% behind.
- `parse_value` reads a `Value` under a format chosen at run time and jiff's arm doesn't. That costs 9% more on an integer epoch and 4% on a float. `TimeReader::read_value` takes 84 against jiff's 72 on a held integer.
- By time, an alternative is quicker on about half the timed sets, by a few ns on short inputs (`invalid_ymd_hms` 34 against 10 ns).

Formats and streams

- W3C against a hand-written split takes 5% more cycles and 4% fewer instructions. Protobuf against prost-reflect takes 4% more cycles and 1% fewer instructions.
- Through `frame`, a hand-written `memchr` or digit loop beats LF, NUL and octet counting by about 1.2 to 2.6 times and RS-framed JSON by about 8 times. The loops fill no `Vec` and skip grippo's checks.

Grok, CEL and XML, timed

- Unanchored, the regex crate's `captures_read` takes 3 to 40% less time than grippo on a grok miss, and anchored grippo is ahead on instructions. regexr rejects an early miss in 17 to 26 ns, quicker than grippo's steps. [Rows](benchmarks.md#the-crates-on-hits-and-misses).
- Against DFA plus PCRE2-JIT, a flow pair hit takes about 1.2 times its time and a firewall deny line about 1.5 times. [Rows](benchmarks.md#grok-against-pcre2-jit).
- A lowered CEL `==` takes about 1.3 times the instructions of a hand-written sonic-rs read and compare. [Rows](benchmarks.md#first-match-and-one--in-instructions).
- The `xml` parser takes 1.35 times quick-xml's bare events at 1 KB, and quick-xml writes no fields. [Rows](benchmarks.md#xml-readers-compared).

The time figures are from older runs than the counts, and benchmarks.md dates each.

## How grippo gets there

Purpose-built code usually beats general-purpose code. So grippo breaks a regex or grok pattern into typed primitives, one per sub-pattern. The timestamp and IP scanners took 11 to 192 ns on the bench lines whatever the line's length, because they stop at the field's end. The regex crate's lazy DFA costs about 1.4 ns for every byte it reads.

From there it's a handful of ideas, used everywhere they fit:

- Try the cheap thing first. A grok parser runs its steps from the start of the line before the DFA.
- Compile what you can. `grok!` and the stock formats write each pattern as straight-line Rust at build time. An anchored syslog hit runs 2,338 instructions against 19,471 for the regex crate reusing its capture locations.
- Read once. JSON and XML are walked once and each field written as it's reached, with no value tree and no second parse.
- Read wide. Strings, brackets, class runs and digits are read 8, 16, 32 or 64 bytes a step.
- Allocate nothing on a miss. A grok miss makes no malloc.
- Pay for a plan only once it pays back. A literal set plans the bucket order of its Teddy search after 32 KiB of search. A single search that spans 32 KiB plans after a 4 KiB probe so a match near the start never pays for it.

See [every technique](benchmarks.md#techniques) with the code it replaced and its measured gain.

## Method

### Where the numbers come from

Every figure is x86_64. There's no arm64 bench host so there's no arm64 column. The NEON paths run their tests under emulation and nothing more.

Instruction counts come from an Intel Core i7-1255U bench host, one fast core pinned, 5 repeats, unless a table names a busier 32-core build host. Timings run on the bench host alone after a 45 s warm-up. The How fast table is one run of `scripts/how_fast.py`: every pair of arms built once and counted together, so its rows agree with each other. [benchmarks.md](benchmarks.md#against-what-youd-otherwise-use-job-by-job) has its revision and date, and the pairs left out.

The build is the release profile with fat LTO, one codegen unit and `-C target-cpu=x86-64-v3` with PCLMULQDQ. We call that the [tuned build](build-optimisation.md). A row with PGO or BOLT on top says so. grippo is a library so your binary's build decides how fast it runs.

The allocator is glibc malloc with `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`. Without that setting an allocation-heavy count moves about 3% from one process to the next ([why](benchmarks.md#why-a-count-moves-between-runs)).

We follow the suite's bench standard. It has three kinds and a number is never set against one of another kind, tool or build.

| Kind | Counts | Run with | Used for |
| --- | --- | --- | --- |
| W benches | `instructions:u` an operation, and CPU time | `cargo bench -p grippo-bench --bench instr` | The gates |
| Micro benches | `instructions:u` a call, start-up removed | `scripts/bench_optimised.py` | One primitive against its alternative |
| Criterion | ns a call | `cargo bench --bench <name>` | Older sections of benchmarks.md |

A micro bench takes the slope between two run lengths so start-up drops out. Why instructions and not time? Identical source compiled twice has moved up to 13% in time and 11.5% in instructions a call on a small function. Between runs of one binary a count repeats to 0.01%. So instructions gate a change and CPU time checks the count didn't miss something (SIMD width, cache misses, a syscall).

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work, setup stayed out of the count and the CPU stayed pinned and quiet.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

### How to run them

```sh
hyperi-ci bench install-runner                                # the gungraun-runner Cargo.lock resolves to
cargo bench -p grippo-bench --bench instr -- --default-tool=perf   # W1 to W7
python3 scripts/bench_optimised.py instr_strmatch --instructions --side --pin 0 --features strmatch
python3 scripts/bench_optimised.py instr_strmatch --instructions --base SHA --features strmatch   # your tree against a revision
cargo bench --bench vs_crates --features grok --no-run         # then scripts/bench_vs_crates.py --exe ./vs_crates --pin 0 --warmup 45
python3 scripts/how_fast.py --out how_fast.tsv                 # the How fast table's run
python3 scripts/how_fast.py --readme how_fast.tsv --chart docs/img   # print the table, write the chart
```

`--base REV` builds REV and your tree in one worktree, because the same code built in another directory doesn't count the same. On a hybrid CPU pin it with `--pin`.
