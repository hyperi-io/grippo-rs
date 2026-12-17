# Performance

How fast grippo is on each job against what you'd use without it, and the conditions each figure was counted under. The README's [how fast table](../README.md#how-fast) is the headline and this page has the figures behind it. The method, every row and the history of each result are in [benchmarks.md](benchmarks.md).

## How fast

On the jobs tested, grippo takes fewer instructions than what you'd otherwise use, on average. The rows where an alternative wins are under [where grippo still loses](#gates-and-where-grippo-still-loses).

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

N is the geometric mean (the fair average for ratios) of the other code's instructions over grippo's across a job's rows.

These averages use the [tuned build](build-optimisation.md) without PGO or BOLT, as of 17 Dec 2026. The [method and every row](benchmarks.md#against-what-youd-otherwise-use-job-by-job) are in benchmarks.md.

## Grok

Compiled grok beats DFA plus PCRE2-JIT on all three stock formats, in ns a hit on the bench host:

| Stock format | grippo | DFA plus PCRE2-JIT |
| --- | --- | --- |
| Access log | 326 | 621 |
| Syslog | 166 | 554 |
| Firewall deny | 491 | 652 |

Syslog sits within 12% of PCRE2-JIT with no DFA in front. A quoted-string field hit went from 12.6 to 5.4 ns and an access-log line through grok from 738 to 373 ns at 1 KB (tuned build). A miss costs 0.5 ns more.

A character-class run goes through a 256-entry table below 16 bytes and vector steps from 16 up. 1 KB of `NOTSPACE` went from 664 to 33 ns (PGO and BOLT). A gsub on a Java `$` pattern went from 2,900 to 2,280 ns and the `IPV4` validator from 54.9 to 29.9 ns (a busy build host, so rows move up to 8%).

A build trained on half of each reference line set and timed on the other half took 8 to 28% off a grok line. The gain was largest on the step interpreter and smallest on compiled code. BOLT on top wasn't measured. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt).

More in [grok against PCRE2-JIT](benchmarks.md#grok-against-pcre2-jit).

## Word lists

A literal set searches in the same instructions in any order. A 64-word miss takes 19,262 instructions whatever order the words were written in (74,955 to 93,112 before). The regex crate takes 74,797 to 127,430. grippo picks the order once a set has searched 32 KiB and refines it after 1 MiB. The build costs 2.6 to 4.6% more than with no planner.

Where matches sit a few bytes apart, an iterator over a set of more than 16 patterns walks aho-corasick's DFA and hands back to Teddy (aho-corasick's SIMD matcher for small word sets) where the DFA sits in its start state. A hit on 32 words went from 164,974 to 79,851 instructions an iteration, under aho-corasick's default 119,511.

More in [a literal set in any order](benchmarks.md#a-literal-set-in-any-order).

### Building on demand

A faster engine is built only once the search repays it, so a short job never pays the build. A cold 32-word job at 64 KiB takes 2.22M instructions against aho-corasick's 2.68M. Built up front it took 3.41M.

Each engine counts the instructions its searches would have saved and builds once they cover its build. Once the count reaches an eighth of the build, the haystack a search has left counts too, so one long search builds early.

| Engine | Starts on | Build priced at | Saves |
| --- | --- | --- | --- |
| The walk of a dense literal set | Teddy | 4,400 instructions a literal byte, plus 40K | 10 a dense byte at 17 patterns, 33 at 32, 51 at 64 |
| More than 64 literals | aho-corasick's noncontiguous NFA | 4 a byte of the NFA's heap | 2 a byte searched |
| A regex meta would give a dense DFA | meta's lazy DFA | 55,000 an NFA state, plus 100K | 9 a byte searched |

The prices are fitted to the sshd words and the PCRE kv regex. A dense build that holds no more heap than the lazy regex is never bought. More in [building on demand](benchmarks.md#building-on-demand).

## JSON

On 300 real NDJSON lines a pass took 268.5 us (1,069 us before), 4 times faster at 895 ns a line (PGO and BOLT, Criterion). The parser walks a record once and writes each field as sonic-rs reaches it, with no value tree. A flat 64-byte line costs 11 ns more on that build.

A record whose root never closes is rejected after one scan of its brackets. 256 B lines cut short went from 13,415 to 458 instructions a line (-96.6%). A line that parses pays 13 to 16 more.

`json::Paths` reads a few named fields. Every row is at or under the best checked sonic-rs row. Small `get1f` is 893 instructions against `get`'s 920 and small `get4` 2,261 against 3,214 for the `Value` row. The wide rows are 2 to 6 times under. Nested reads are 5% under the best checked sonic-rs row on `nest`, 49% on `idx` and 69% on `mask`.

More in [JSON, read once](benchmarks.md#json-read-once).

## XML

The `xml` parser reads a 1 KB document in about 2.3 us (5.5 times less than `xml::to_json` and then the JSON parser) at about 445 MB a second. `xml::Paths` reads three fields and stops. An early read costs the same at every size. A read to the end takes 28% less time than quick-xml's bare events (605 against 835 us a pass of 100 documents at 4 KB). It is built on a memchr scanner that is 2.2 to 2.6 times as fast as quick-xml at every size. These figures are from a PGO and BOLT build.

More in [XML, read once](benchmarks.md#xml-read-once).

## CEL filters

Lowered filters (CEL expressions compiled to native checks) run 48 to 158 times as fast as cel's interpreter on small records and 15 to 18 times on a large one. A lowered `==` costs 1.1 to 1.2 times a hand-written sonic-rs `==` in time. 986 filters as one `ProgramSet` answer in 623 to 647 ns a record. Run one by one they take 67 to 73 us when the match comes last or never. These timings are from a PGO and BOLT build (6 Dec 2026 run).

In instructions (17 Dec 2026 run, see [How fast](#how-fast)) the set picks the first of 986 rules with 1.68 times fewer instructions than a hand-written loop of two sonic-rs reads and a `HashMap` lookup. A filter on a CEL expression takes 1.96 times fewer instructions than hand-written sonic-rs reads. A lowered `==` on a string is a different measure and costs 1.34 times the hand-written read and compare (1,134 instructions against 849 on a 64-byte record, 11 Dec 2026 run).

More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

A named parser hop adds about 30 ns to its parser and a second about 25 more, so name the parsers on a hot path. `ParsePlan` runs the chain. `auto` adds one signature pass (25 to 30 ns on a syslog line). `auto*` looks at every value a parser writes, about 13 ns each, so keep it for nesting you don't know. Against the layered driver it replaced, four formats in turn went from 956 to 673 ns.

The detector tests the start of a line against the anchored markers first. A 1 KB line nothing claims takes 95.7 ns (1,611 before). It takes 95.7 ns with 16 grok formats registered too, once a pattern that can only match from the start anchors its marker there (2,532 before). The prefilter stays on. With it off the mixed stream gave back its gain (1,081 against 926 ns). These figures are from a PGO and BOLT build.

More in [the driver](benchmarks.md#the-driver).

## Timestamps

grippo takes the fewest instructions on 24 of the 39 timestamp sets that have an alternative among jiff, chrono, time, speedate and httpdate, and ties on 3. This takes the quicker of its `parse_value`, `TimeReader::read_value` and text-reader arms on each set (17 Dec 2026 run). The widest leads are `invalid_clf` (203 against 1,379), `clf` (254 against 1,490) and `invalid_syslog` (174 against 987).

jiff takes fewer on the other 12, all count rows: `epoch_int` (72 against 69), `epoch_uint_s` (73 against 69), `epoch_int_ms` (83 against 82), `epoch_uint_ms` (84 against 82), `epoch_int_ns` (79 against 78) and the seven held sets, 7 to 12 behind. The typed entry, `TimeReader::read_number`, is benched on its own and isn't in that count. It takes 71 instructions on `epoch_int` and `epoch_uint_s` against jiff's 69.

By elapsed time (12 Dec 2026 run, bench host) grippo is quicker on 8 of the 18 sets with an ns run and an alternative, ties on `ymd_hms_utc` and `splunk_n`, and an alternative is quicker on the other 8. Ranked by the gap in ns, the widest grippo leads are `any_after_3` (84 against 153 ns), `invalid_clf` (32 against 98) and `clf` (23 against 87). Ranked the same way, the widest losses are `invalid_ymd_hms` (34 against 10), `epoch_ms` (22 against 13), `invalid_http_date` (33 against 25) and `invalid_iso` (15 against 8). Read a gap under 5% as a tie.

More in [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

On HTTP headers without a body, grippo takes 1.18 times fewer instructions than httparse. INI, TOML, MessagePack and protobuf take 1.00 to 1.03 times fewer than the crates they wrap, and CSV 5.26 times fewer than the csv crate (17 Dec 2026 run, see [How fast](#how-fast)). W3C has no crate. It runs 14.4 times under the csv crate and 1.04 times under a hand-written split. In cycles W3C costs 5% more than the hand split and protobuf 4% more than prost-reflect.

logfmt took 2,300.8 instructions a line against 3,006.9 for a split that writes the same fields, 23% fewer (16 Dec 2026 run). The logfmt benchmark can't run at the 17 Dec revision, because its setup check fails. So logfmt has no row in How fast.

The key=value parser takes multi-byte delimiters (`a::1 | b::2`). Most bytes cost one table lookup. The dedicated scan for one-byte delimiters, which nearly every source uses, runs misses 28 to 31% faster than the one-byte-only parser it grew from, and hits stay within 7% of it. The syslog reader's Cisco forms are off by default. With `cisco: true`, Cisco-style headers without Cisco evidence take 7.1% more instructions and the Cisco forms take 48% more.

More in [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

## Stream splits against hand-written code

In chunks of 320 records, LF and NUL framing through `frame_each` costs fewer instructions than a hand-written `memchr` loop. A record a call, `frame` costs 2.2 to 2.6 times its hand loop and `frame_each` 1.5 to 2.1 times. Octet counting in chunks costs 1.1 to 1.2 times its digit parse. A stream plan that holds nothing between inputs runs a stateless kernel over the next one. LF and NUL find their delimiters 64 bytes a step and octet counting reads each count in place. The hand loops do less than grippo (no `Frame` pushed to a `Vec`, and no cap, `\r` or byte order mark checks), so each ratio is an upper bound on what framing costs.

The JSON splits beat serde_json 5.4 times for `concat` and 11 times for `array` in chunks. `seq` (JSON values each led by an RS byte, 0x1E) costs 7.6 times a `memchr` split at RS that never finds where a value ends. A Docker json-file log line (a JSON object whose `log` string holds the container's output) takes 3,547.5 instructions a record. That is 4.6 times under sonic-rs `get_many` and 7.3 times under its struct read. W3's `receiver.frame` falls 30.5%, from 76.4m to 53.1m instructions.

MessagePack splits take 2.83 times fewer instructions than rmp-serde on average (17 Dec 2026 run, see [How fast](#how-fast)). Against a hand-written marker walk that checks nothing, a record a call through `frame_each` takes 1.7 times the instructions. In chunks of 320 records the split is under the marker walk (75,466 against 77,804 instructions a call through `frame_each`, build host). The 12 Dec table for MessagePack is in [benchmarks.md](benchmarks.md#stream-splits-against-hand-written-code).

Plain arms in the table below make a fresh `FrameState` a record. `-reuse` keeps one state and `-chunk` frames 320 records a call. `frame` fills a `Vec` and `frame_each` hands each record to a closure. Before is the build without the stream kernels. The figures are instructions a record from `perf stat` on one pinned core (12 Dec 2026 run), with a hand loop beside each:

| Arm | Before | Through `frame` | Through `frame_each` | Hand loop | `frame` / hand | `frame_each` / hand |
| --- | --- | --- | --- | --- | --- | --- |
| `lf` | 558.3 | 351.7 | 259.5 | 136.4 | 2.58 | 1.90 |
| `lf-reuse` | 416.3 | 303.7 | 206.5 | 136.4 | 2.23 | 1.51 |
| `lf-chunk` | 135.9 | 118.2 | 63.4 | 70.9 | 1.67 | 0.89 |
| `nul` | 545.3 | 351.8 | 252.3 | 137.4 | 2.56 | 1.84 |
| `nul-reuse` | 406.3 | 303.8 | 199.3 | 137.4 | 2.21 | 1.45 |
| `nul-chunk` | 131.9 | 118.2 | 55.2 | 70.9 | 1.67 | 0.78 |
| `counted` | 564.0 | 293.4 | 232.4 | 112.4 | 2.61 | 2.07 |
| `counted-reuse` | 425.0 | 245.4 | 179.4 | 112.4 | 2.18 | 1.60 |
| `counted-chunk` | 159.2 | 87.2 | 81.6 | 73.4 | 1.19 | 1.11 |
| `concat-chunk` | 1,031.5 | 1,034.4 | 1,022.0 | 5,543.7 | 0.19 | 0.18 |
| `seq-chunk` | 1,124.4 | 1,127.4 | 1,114.0 | 148.4 | 7.60 | 7.51 |
| `array-chunk` | 1,066.9 | 1,070.9 | 1,076.6 | 11,809.4 | 0.09 | 0.09 |

More in [stream splits against hand-written code](benchmarks.md#stream-splits-against-hand-written-code).

## Against ripgrep

On a pattern anchored at the start, grippo parses 332,500 lines held in memory in 0.010 s (30 ns a line, fields included). `rg -c` reads the 207 MB file, finds the line ends and counts matches in 0.28 s. On an unanchored pattern grippo takes 0.097 s and rg 0.09 to 0.11 s. The two do different work. grippo rejects an anchored line from its first few bytes and writes every field of a match. rg runs the regex over the whole file. Both read the same lines, warm in the page cache, and `rg -c` gets the regex each grok pattern expands to:

| Pattern | Lines that match | grippo, parse every line | `rg -c` |
| --- | --- | --- | --- |
| `^%{TIMESTAMP_ISO8601} %{LOGLEVEL} %{GREEDYDATA}` | 2,000 | 0.010 s, 30 ns a line | 0.28 s |
| `%{SYSLOGTIMESTAMP} %{SYSLOGHOST} %{DATA}...: %{GREEDYDATA}`, unanchored | 13,440 | 0.097 s, 291 ns a line | 0.09-0.11 s |

More in [against ripgrep](benchmarks.md#against-ripgrep).

## Scrubbing

A 256-byte line costs 1.83 us with no rule's keyword in it (3.66 before) and 2.86 us with a token to redact (4.40 before). A line costs less when fewer rules' keywords appear in it. On 16,834 real lines (623 bytes on average) every layer together takes 10.0 us a line (15.8 before). Of that the secret rules take about 3.1 us, the text layer 2.5 and the PII checks 4.4. These figures are from a PGO and BOLT build.

More in [scrubbing a line](benchmarks.md#scrubbing-a-line).

## Whole workloads

Around parsing, scrubbing and typing the row cost the most. Scrubbing is 74% of the instructions and 81% of the elapsed time of a syslog receiver line (W3). Typing and building the row costs more than parsing it in a loader (W1). The `instr` bench counts the instructions of a whole application step on corpus data, so a change that moves cost between stages shows. The "Where the cost sits" column gives shares of instructions unless it says time.

| Workload | What it is | Where the cost sits | Rows |
| --- | --- | --- | --- |
| W1, a loader | JSON records into fields, typed rows and a store | Typing and building the row costs more than parsing it | [W1](benchmarks.md#w1-a-loader) |
| W2, a transform | grok the access log, then gsub, convert, a date and two CEL conditions | The steps cost twice the grok | [W2](benchmarks.md#w2-a-transform) |
| W3, a receiver | syslog framed, parsed, checked against 1,008 literals, filtered and scrubbed | Scrubbing is 74% of a line | [W3](benchmarks.md#w3-a-receiver) |
| W4, an agent | Windows events as XML, twelve filters, a mask and a scrub | The walk of the record, not the rules | [W4](benchmarks.md#w4-an-agent) |
| W5, hostile records | the worst JSON records of the corpus | Reading one value from a wide record through `Fields` costs 4.3 times the raw read | [W5](benchmarks.md#w5-hostile-records), [checking a record whole](benchmarks.md#checking-a-record-whole) |
| W6, binary records | MessagePack and OTLP protobuf into typed rows and fields | The typed row | [W6](benchmarks.md#w6-binary-records) |
| W7, the foundation arms | filter sets, first match, sizes, gzip, a compile of 632 rules | One `ProgramSet` against its rules run in turn | [filters](benchmarks.md#w7-the-arms-the-placements-add-filters), [sizes](benchmarks.md#w7-the-arms-the-placements-add-sizes) |

More in [whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions).

## Metrics

With the `metrics` feature, `grippo_parse_tier_total{parser, tier}` counts each record a grok parser handled, by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. A pattern you expected to be native that shows up under `regex` is the one to look at: `Grok::explain` says why it stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` runs every `n`th line on the regex as well as the steps. `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which should never happen. Each sampled line is timed both ways. When the steps take more than twice the regex's time (averaged over 16 samples or more) the parser runs the regex first. The price (the cost estimate `Grok::explain` gives from a pattern's steps) can't see a line that hands over to the regex, and the shadow can.

See the [driver's counters](parse.md) and the [matcher's](strmatch.md).

## Gates, and where grippo still loses

Each job below is one where the alternative takes fewer instructions or less time than grippo. Each is a grippo problem to fix. A figure is from the 17 Dec 2026 run unless its line gives another date. See [every average](benchmarks.md#against-what-youd-otherwise-use-job-by-job).

### Rows behind the alternative

52 rows are behind the alternative they're set against. The 9 `instr_strmatch` and `instr_ua` rows below show their gap on 0.4.0 too. 8 of them lost then as well. `is-match` is the one that wasn't behind then (0.4.0 was 0.16% ahead). A gap under 1% is inside the noise of the two arms.

| Row | Behind the alternative, after | Before |
| --- | ---: | ---: |
| instr_strmatch/build-pcre-kv | +93.44% | +229.8% |
| instr_strmatch/cold-pcre-kv | +72.48% | +184.2% |
| instr_strmatch/x-empty-captures-fold | +2.06% | +2.0% |
| instr_strmatch/x-captures-fold | +0.56% | +0.6% |
| instr_strmatch/find-iter-set-32-regex-tier | +0.53% | +0.5% |
| instr_strmatch/x-pcre-line-end-list-for | +0.35% | +1210.7% |
| instr_strmatch/is-match | +0.16% | -0.2% |
| instr_strmatch/find-iter-ci-set-2-miss | +0.13% | +557.9% |
| instr_ua/grippo/device | +4.70% | +1.6% |

- 43 `instr_time` rows are behind jiff 1.1.1. They have no 0.4.0 figure, because the arm carried jiff 1.0.3.
- 33 of those are epoch rows, 1.1% to 15.4% behind. 10 are the `held_int` rows, 17.5% to 34.6% behind.
- 0.4.0 took 743 instructions to parse an integer epoch with `parse_value`. 0.5.0 takes 75 and jiff 69.

### Jobs where grippo loses

**Stream splits** ([rows](benchmarks.md#stream-splits-against-hand-written-code))

- Through `frame`, a hand-written `memchr` or digit loop beats LF, NUL and octet counting by 1.2 to 2.6 times and RS-framed JSON by 7.6 times (12 Dec run, the table above).
- The loops fill no `Vec`, skip grippo's checks and, for RS, never find where a value ends.
- Matched for work, grippo wins in chunks. A record a call it takes 1.3 to 1.4 times the loop (LF 0.733, NUL 0.786, counted 0.724).
- MessagePack split against a hand-written marker walk on rmp: grippo takes 1.7 times the instructions a record a call through `frame_each` (0.577). In chunks it takes fewer.
- JSON splits against a memchr split that finds line ends only: grippo runs at 1.8 to 5.5 GiB/s and the memchr split at 21.7 to 22.7. LF is 13.7 against 21.7 (8 Dec run, PGO and BOLT, [framing JSON](benchmarks.md#framing-json)).

**Formats** ([rows](benchmarks.md#formats-over-the-crates-they-wrap))

- W3C against a hand split: grippo takes 5% more cycles (0.95) and 4% fewer instructions.
- Protobuf (OTLP logs) against prost-reflect: grippo takes 4% more cycles (0.96) and 1% fewer instructions.
- A device read against ua-parser: grippo takes 5% more (0.951).

**Timestamps** ([rows](benchmarks.md#timestamps-against-the-crates))

- Epoch times against jiff: grippo takes 9% more instructions on an integer and 4% on a float. `parse_value` reads a `Value` under a format chosen at run time. Jiff's arm doesn't.
- Epoch counts against jiff: `parse_value` takes up to 12 more instructions on the count rows and the held rows 7 to 12 more (`held_int` 84 against 72). The typed `read_number` takes 2 more on `epoch_int` and `epoch_uint_s`.
- By elapsed time (12 Dec run, bench host) an alternative is quicker on 8 of 18 sets. Ranked by the gap in ns, the widest are `invalid_ymd_hms` (34 against 10), `epoch_ms` (22 against 13), `invalid_http_date` (33 against 25) and `invalid_iso` (15 against 8). `iso_offset` and `iso_z` trail `time` by 2 and 3 ns.

**Word lists and regexes** ([rows](benchmarks.md#against-what-youd-otherwise-use-job-by-job))

- 32 words then `=\d+`, and a 2-word case-insensitive miss, against a regex alternation: grippo takes 0.5% and 0.1% more (0.995 and 0.999).
- A cold PCRE kv regex on one firewall line against the regex crate: grippo takes 1.72 times the instructions (763K against 443K). Building it alone takes 1.93 times (661K against 342K). See [building on demand](benchmarks.md#building-on-demand).

**CEL and XML**

- A lowered CEL `==` against a hand-written sonic-rs read and compare: grippo takes 1.34 times the instructions (1,134 against 849 on a 64-byte record, 11 Dec run) and 1.1 to 1.2 times the time (6 Dec run, PGO and BOLT). See [the rows](benchmarks.md#first-match-and-one--in-instructions).
- The `xml` parser with fields written (30 Nov run, PGO and BOLT) takes 1.35 times quick-xml's bare events at 1 KB (252.0 against 187.0 us a pass of 100). It takes 1.2 times xmlparser and 1.12 times simdxml, and 1.53 times simdxml at 4 KB. The others write no fields. See [XML readers compared](benchmarks.md#xml-readers-compared).

**Grok against the regex crate and regexr** ([rows](benchmarks.md#the-crates-on-hits-and-misses))

- A grok miss against the regex crate's `captures_read` (6 Dec run): `captures_read` takes 3 to 40% less time and 3 to 28% fewer instructions unanchored, and 4 to 31% less time anchored. Anchored instruction counts show grippo ahead (166 to 332 against 335 to 481).
- A firewall grok hit on the portable build (plain x86-64, no target flags) against the grok crate: grippo takes 1.5% more (1,390 against 1,369 ns, 6 Dec run).
- A grok line that matches by its second branch: grippo takes 1.5 times the regex (20.6 against 13.8 us at 256 B, 29 Nov run).
- A grok line the steps give up on after the DFA found it: grippo takes about 1.5 times the regex (29 Nov run).
- An early grok miss: regexr rejects it in 17 to 26 ns, quicker than grippo's steps (27 Nov run).

**Grok against PCRE2-JIT** ([rows](benchmarks.md#grok-against-pcre2-jit))

- A flow pair grok hit against DFA plus PCRE2-JIT: grippo takes 1.22 times (371 against 303 ns).
- A firewall deny line on real lines: grippo takes 1.53 times (1,303 against 853 ns a line).
- Compiled stock formats on hits against PCRE2-JIT run alone: grippo takes 1.29, 1.12 and 2.17 times (access log, syslog, firewall, 28 Nov run).
- A compiled syslog late miss against DFA plus PCRE2-JIT: grippo takes 12% more (37 against 33 ns, 28 Nov run).

## 0.5.0 against 0.4.0

**0.5.0 (the Gunrain grind) takes fewer instructions than 0.4.0 on 809 of 1,782 rows, within 2% of them on 902 and more than 2% more on 71. 52 rows still cost more instructions than the alternative a developer would use.**

Both trees were built the same way in one directory on the bench host (release profile, `tcache_count=4096`, one fast core pinned) and read as `instructions:u` an iteration. W1 to W7 CPU time is a second, pinned pass after a 45 s warm-up. The 0.4.0 side is the v0.4.0 tree with the 0.5.0 bench sources ported onto it. The [success table](success-table.md) lists every row with its tier and verdict. 406 rows have no 0.4.0 figure (new in 0.5.0, or the 0.4.0 arm can't run) and 115 `instr_time` arms have no 0.5.0 one because their crate versions changed. The d set bench isn't in the 0.5.0 tree so it has no rows.

### By source

A row counts as faster or slower when its instruction count moves past 2% between 0.4.0 and 0.5.0. The `vs_crates` rows include the alternatives' own arms and the seven `W*/control` rows are the harness with no work in it.

| Source | Rows | Faster | Within 2% | Slower | Median delta |
| --- | ---: | ---: | ---: | ---: | ---: |
| W1 | 13 | 8 | 4 | 1 | -3.3% |
| W2 | 7 | 2 | 4 | 1 | -0.5% |
| W3 | 6 | 5 | 0 | 1 | -7.3% |
| W4 | 7 | 4 | 2 | 1 | -3.3% |
| W5 | 6 | 4 | 1 | 1 | -4.4% |
| W6 | 5 | 4 | 0 | 1 | -11.8% |
| W7 | 34 | 19 | 13 | 2 | -2.7% |
| instr_cel_parse | 4 | 2 | 1 | 1 | -20.0% |
| instr_cel_time | 15 | 9 | 6 | 0 | -2.6% |
| instr_csv | 2 | 1 | 1 | 0 | -28.0% |
| instr_detect | 18 | 12 | 4 | 2 | -5.6% |
| instr_find_agree | 389 | 271 | 118 | 0 | -6.6% |
| instr_grok_list | 19 | 9 | 6 | 4 | -0.1% |
| instr_hostile | 8 | 4 | 4 | 0 | -1.9% |
| instr_http | 2 | 2 | 0 | 0 | -13.8% |
| instr_ini | 2 | 0 | 2 | 0 | +0.0% |
| instr_int | 12 | 12 | 0 | 0 | -9.6% |
| instr_json_frame | 58 | 22 | 34 | 2 | -0.0% |
| instr_line_end_d | 15 | 9 | 6 | 0 | -7.8% |
| instr_lines | 14 | 0 | 14 | 0 | -0.6% |
| instr_one | 12 | 1 | 11 | 0 | +0.0% |
| instr_open | 6 | 1 | 5 | 0 | -0.2% |
| instr_pairs | 14 | 7 | 7 | 0 | -6.2% |
| instr_paths_small | 209 | 95 | 113 | 1 | -0.1% |
| instr_scrub | 54 | 29 | 8 | 17 | -5.2% |
| instr_set | 115 | 53 | 57 | 5 | -1.1% |
| instr_strmatch | 474 | 140 | 326 | 8 | +0.0% |
| instr_syslog | 8 | 1 | 2 | 5 | +2.0% |
| instr_time | 115 | 62 | 52 | 1 | -45.9% |
| instr_tokio | 4 | 4 | 0 | 0 | -6.0% |
| instr_ua | 6 | 0 | 5 | 1 | +0.3% |
| instr_w3c | 3 | 1 | 2 | 0 | +0.0% |
| instr_xml_fields | 14 | 4 | 8 | 2 | -0.1% |
| instr_xml_reads | 14 | 0 | 14 | 0 | -0.1% |
| instr_xml_repeats | 14 | 7 | 6 | 1 | -10.3% |
| vs_crates | 84 | 5 | 66 | 13 | +0.0% |
| All | 1782 | 809 | 902 | 71 | - |

### W1 to W7 CPU time

Instructions and CPU time on the pinned core, median of each workload's rows without its control:

| Workload | Rows | Instructions, median | CPU time, median | Rows slower in CPU time |
| --- | ---: | ---: | ---: | ---: |
| W1 | 12 | -3.4% | -6.4% | 0 |
| W2 | 6 | -0.8% | -3.5% | 2 |
| W3 | 5 | -8.1% | -16.3% | 0 |
| W4 | 6 | -3.9% | -2.2% | 1 |
| W5 | 5 | -5.3% | -6.4% | 0 |
| W6 | 4 | -12.6% | -11.2% | 0 |
| W7 | 33 | -3.1% | -3.8% | 2 |

CPU time moves the way instructions do, and W3 gains most. Five rows are slower in CPU time by more than 2%: W2/conditions +4.5%, W2/convert +2.3%, W4/copy +3.2%, W7/compile-routing +5.3% and W7/firstcall-fields +9.4%. Only W7/compile-routing (+4.4%) is slower in instructions as well.

## Slower than 0.4.0

71 rows take more than 2% more instructions. 7 are the harness control, 13 are the alternatives' own arms and 51 are grippo's. The largest moves are `instr_cel_parse/refuse-span` (+502.2%, 15.9M to 96.1M instructions, because it reads each refusal's span, which runs cel's parser for the diagnostic), the two `lf-ndjson` chunk rows in `instr_json_frame` (+96.4% and +50.2%) and `vs_crates/syslog_anchored.grippo.early_miss` (+39.4%, 148 to 207 instructions where the regex crate takes 335). See the [full list](success-table.md#slower-than-040).

## How grippo gets there

Purpose-built code usually beats general-purpose code. So grippo breaks a regex or grok pattern into typed primitives, one per sub-pattern. The timestamp and IP scanners took 11 to 192 ns on the bench lines whatever the line's length, because they stop at the field's end. The regex crate's lazy DFA costs about 1.4 ns for every byte it reads.

From there it's a handful of ideas, used everywhere they fit:

- Try the cheap thing first. A grok parser runs its steps from the start of the line before the DFA. That took a timestamp-level-message hit from 397 to 178 ns, under PCRE2-JIT's 306.
- Compile what you can. `grok!` and the stock formats write each pattern as straight-line Rust at build time. An anchored syslog hit runs 2,338 instructions against 19,471 for the regex crate reusing its capture locations.
- Read once. JSON and XML are walked once and each field written as it's reached, with no value tree and no second parse. On 300 real lines a pass went from 1,069 to 268.5 us (Criterion, PGO and BOLT).
- Read wide. Strings, brackets, class runs and digits are read 8, 16, 32 or 64 bytes a step. A 1 KB `NOTSPACE` run went from 664 to 33 ns (PGO and BOLT).
- Allocate nothing per record. A miss makes no malloc, and a rewritten value goes straight into the sink's buffer.
- Pay for a plan only once it pays back. A literal set plans the bucket order of its Teddy search after 32 KiB of search. A single search that spans 32 KiB plans after a 4 KiB probe so a match near the start never pays for it.

See [every technique](benchmarks.md#techniques) with the code it replaced and its measured gain.

## Method

### Where the numbers come from

Every figure is x86_64. There's no arm64 bench host so there's no arm64 column. The NEON paths run their tests under emulation and nothing more.

The How fast averages ran on an Intel Core i7-1255U bench host, one core pinned, 5 repeats, at revision 937ba5777. Instruction counts elsewhere come from a 32-core build host or the bench host, and a table names which where it can. Anything timed runs on the bench host alone: a quiet hybrid i7-1255U, pinned to one fast core after a 45 s warm-up.

The build is the release profile with fat LTO, one codegen unit and `-C target-cpu=x86-64-v3` with PCLMULQDQ. We call that the [tuned build](build-optimisation.md). A row with PGO or BOLT on top says so. grippo is a library so your binary's build decides how fast it runs.

The allocator is glibc malloc with `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`. Without that setting an allocation-heavy count moves about 3% from one process to the next ([why](benchmarks.md#why-a-count-moves-between-runs)).

We follow the suite's bench standard, and it has three kinds. A number is never set against one of another kind, tool or build.

| Kind | What it counts | Run with | Used for |
| --- | --- | --- | --- |
| W benches | `instructions:u` an operation of a whole application step on corpus data, and CPU time on the bench host | Gungraun (`cargo bench -p grippo-bench --bench instr`) | The gates. A change that moves cost between stages shows here |
| Micro benches | `instructions:u` a call, the slope between two run lengths so start-up drops out | `scripts/bench_optimised.py` over `crates/grippo/examples/instr_*.rs` | One primitive against the code you'd otherwise write or the crate you'd otherwise use |
| Criterion | ns a call | `cargo bench --bench <name>` | The older sections of [benchmarks.md](benchmarks.md), and the cost table `grippo::cost` reads |

Why instructions and not time? Identical source compiled twice has moved up to 13% in time and 11.5% in instructions a call on a small function. Between runs of one binary a count repeats to 0.01%. So instructions gate a change and CPU time checks the count didn't miss something (SIMD width, cache misses, a syscall).

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work, setup stayed out of the count and the CPU stayed pinned and quiet.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

### How to run them

```sh
hyperi-ci bench install-runner                                # the gungraun-runner Cargo.lock resolves to
cargo bench -p grippo-bench --bench instr -- --default-tool=perf   # W1 to W7
python3 scripts/bench_optimised.py instr_strmatch --instructions --side --pin 0 --features strmatch
python3 scripts/bench_optimised.py instr_strmatch --instructions --base SHA --features strmatch   # your tree against a revision
cargo bench --bench vs_crates --features grok --no-run         # then scripts/bench_vs_crates.py
```

`--base REV` builds REV and your tree in one worktree, because the same code built in another directory doesn't count the same. On a hybrid CPU pin it with `--pin`.
