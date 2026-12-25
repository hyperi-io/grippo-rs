# Performance

grippo takes less CPU than the code you'd otherwise write or pull in on most jobs. The ones where an alternative still wins are under [where alternatives win](#where-alternatives-win). Every figure is x86_64, measured as [method](#method) says. The README's [how fast table](../README.md#how-fast) is the headline. See [benchmarks.md](benchmarks.md) for the individual comparisons and their history.

## How fast

Every row here runs on real logs that you can fetch with one command and check: `python3 scripts/corpus_fetch.py`. The chart shows how many times faster grippo runs each job than the alternative. The dot is the middle case, where half the cases gain more and half less, and the line runs from the lowest case to the highest. The build is the [tuned build](build-optimisation.md) without [PGO or BOLT](build-optimisation.md#profile-guided-builds-and-bolt).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of how many times faster grippo runs by job and alternative on a log axis: each dot is the middle case and its line the range of the cases, from jobs where the alternative can win to stock grok patterns on lines they don't match, against the grok crate" src="img/how-fast-light.svg">
</picture>

Each figure below, as in the README, is one case: the pattern and log where grippo gains most time, of those with at least 2,000 lines. How much less CPU it uses is the count of instructions in that same case. For grok it's a line that matches. The middle case and the range of every job are in the table under it.

| Job | grippo runs |
| --- | --- |
| Timestamps | Up to 5x faster on 5x less CPU than jiff, and up to 6x faster on 5x less CPU than chrono |
| Log formats and streams | Up to 14x faster on 17x less CPU than serde_json, and up to 7x faster on 7x less CPU than sonic-rs |
| CEL filters | Up to 4x faster on 3x less CPU than the cel crate's interpreter |

<details>
<summary>Every job and alternative: the top case, the middle and the range, largest middle first</summary>

| Job | Against | Top case | Its lines | Time | Middle | Range | Instructions | Middle | Range |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Split a stream into records | serde_json | array@flypaper-chunk vs array@flypaper-serde-chunk | 2,737 | 13.6x | 6.4x | 3.4x to 13.6x | 16.6x | 7.9x | 4.2x to 16.6x |
| Split a stream into records | sonic-rs | concat@flypaper-chunk vs concat@flypaper-sonic-chunk | 2,737 | 7.0x | 5.6x | 2.8x to 7.0x | 6.8x | 5.9x | 2.5x to 6.8x |
| Parse a timestamp | chrono | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/chrono-0.4.46-items | 3,165 | 6.2x | 5.3x | 1.3x to 6.2x | 5.5x | 5.4x | 1.5x to 6.6x |
| Parse a timestamp | jiff | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/jiff-1.1.1-strtime | 3,165 | 4.9x | 4.2x | 1.7x to 4.9x | 4.6x | 4.6x | 1.8x to 5.7x |
| Filter JSON records with a CEL expression | the cel crate's interpreter | sessions@flypaper/lowered vs sessions@flypaper/cel-direct | 3 of 2,737 | 3.6x | 3.4x | 3.2x to 3.6x | 3.2x | 3.0x | 2.9x to 3.2x |
| Read a user agent | ua-parser | grippo/user_agent vs ua_parser/user_agent | 14,366 | 1.7x | 1.7x | 1.2x to 1.8x | 1.7x | 1.6x | 1.0x to 1.7x |
| Read CSV | the csv crate | grippo-stream@campaign-ips vs csv-stream@campaign-ips | 3,789 | 2.3x | 1.5x | 0.7x to 2.3x | 2.2x | 1.6x | 1.1x to 2.2x |
| Split a stream into records | a hand-written memchr loop | lf@syslog-each-chunk vs lf@syslog-memchr-chunk | 18,996 | 1.5x | 1.3x | 1.1x to 1.5x | 1.4x | 1.1x | 0.7x to 1.4x |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | sessions@flypaper/lowered vs sessions@flypaper/hand | 3 of 2,737 | 1.2x | 1.1x | 0.9x to 1.2x | 1.0x | 0.9x | 0.8x to 1.0x |

</details>

A figure over 1x means grippo takes less, and one under 1x is a loss. Where an alternative can be written several ways, its fastest way on each case counts. [how-fast.tsv](data/how-fast.tsv) has every case, the losses included.

### The logs

| Log | Source | Licence | What we read |
| --- | --- | --- | --- |
| Syslog, mail and login, web access, iptables | [Honeynet Scan of the Month 34](http://log-sharing.dreamhosters.com/) | "public; use for whatever you want" | a Linux honeypot in 2005 |
| Syslog, login, web access | [Zenodo 20001206](https://zenodo.org/records/20001206) | MIT | servers of two public bodies in Indonesia |
| Login | [SecRepo](https://www.secrepo.com/) | CC-BY-4.0 | one server's `auth.log` |
| Web access | [Zenodo 18895701](https://zenodo.org/records/18895701) | CC-BY-4.0 | an online shop |
| Web access | [NASA, July 1995](https://ita.ee.lbl.gov/html/contrib/NASA-HTTP.html) | freely redistributed | the lines a combined log rule doesn't match |
| FortiGate traffic, Suricata events | [Splunk BOTS v1](https://github.com/splunk/botsv1) | CC0 | a security exercise's network |
| Cisco ASA | [Splunk BOTS v3](https://github.com/splunk/botsv3) | CC0 | the same, two years on |
| User agents | [uap-core](https://github.com/ua-parser/uap-core) | Apache-2.0 | browser strings its contributors collected |
| Honeypot sessions (JSON) and campaigns (CSV) | [flypaper](https://github.com/zer0contextlost/flypaper) | CC-BY-4.0 | an SSH and web honeypot in 2026 |

We take up to 4,000 lines of each file, repeats included, spread evenly from its start to its end, and [the manifest](../crates/grippo-bench/benches/instr/fixtures/manifest.toml) pins each download by its sha256. The online shop's log is out of the grok row, because its client addresses were swapped for names such as `IP_000001`, which no grok address matches. The regexes come from [logalize](https://github.com/deponian/logalize) (MIT), the word lists from logalize and the [OWASP CRS](https://github.com/coreruleset/coreruleset) (Apache-2.0), and the sshd patterns from the [CrowdSec hub](https://github.com/crowdsecurity/hub) (MIT). We ran all 15 of logalize's regexes, each on the logs it matches a line of, and all four of its word lists, two of CRS's file-name lists and all 16 sshd patterns. None was chosen by its speed.

## Grok

A stock format in its anchored spelling (`^%{NAME}$`) runs as compiled code, so it saves more than a pattern of your own. A line the pattern doesn't match is counted apart from one it does, because the two save very different amounts. Against the regex crate grippo saves most on a match, and against the grok crate on a miss.

Compiled stock formats beat a DFA in front of PCRE2-JIT on a hit. PCRE2-JIT run alone beats them on a hit, and on a late miss for the firewall deny line. See [the PCRE2-JIT comparison](benchmarks.md#compiled-stock-formats-against-pcre2-jit).

A profile-guided build trained on your own lines takes more off a grok line, most on the step interpreter. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt).

## Word lists

grippo starts reordering the words of a literal set after 32 KiB of searching and improves the order again after 1 MiB, so reuse a set across searches and later ones take fewer instructions. The order you wrote the words in then stops mattering to a miss ([a literal set in any order](benchmarks.md#a-literal-set-in-any-order)).

### Building on demand

grippo delays building its faster engine on a short search, and a long input can justify building it early, so a one-off job usually skips the build. The [cold-job rows and what each build costs](benchmarks.md#building-on-demand) are in benchmarks.md.

## JSON

`json::Paths` reads a few named fields without building a value tree ([JSON fields from small records](benchmarks.md#json-fields-from-small-records)). Writing parsed fields as JSON builds no tree, which is what it saves over a serde_json `Value` built by hand. A record whose root never closes is rejected after one scan of its brackets, so a truncated line costs far less than a failed parse.

## XML

`xml::Paths` takes selected fields from an XML document and skips the subtrees outside the paths it was asked for. The full `xml` parser checks UTF-8, matching tags and references and writes every field. See [XML readers compared](benchmarks.md#xml-readers-compared).

## CEL filters

A filter on a CEL expression reads the fields it names straight from the record, where the cel crate's interpreter needs the whole record as values first. The table's cases are one three-term filter over Suricata events and one over honeypot sessions. A `ProgramSet` of 986 rules is counted against hand-written reads and `HashMap` lookups on test records. More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

Name the parsers in `ParsePlan` when you know the input formats. `auto` checks each line's signature and `auto*` also examines every value a parser writes, so keep `auto*` for nesting you don't know. The detector tests the start of a line against the anchored markers first, so a line nothing claims is cheap to reject. See [the driver](benchmarks.md#the-driver).

## Timestamps

Web, syslog and other times read by a format string save the most. jiff takes fewer instructions on an epoch that is already a number. See [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

The CSV row is one long file through one reader on each side. INI, TOML, MessagePack and protobuf run on the crates they wrap, so they stay about level with them. The key=value parser takes multi-byte delimiters (`a::1 | b::2`), and the syslog reader's Cisco forms are off by default because they cost extra instructions when switched on. See [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

## Stream splits against hand-written code

In chunks of 320 records, `frame_each` (which hands each record to a closure rather than filling a `Vec`) takes fewer instructions than a hand-written loop for LF, NUL and checked octet-counted framing, and about as many as a MessagePack marker walk. MessagePack through `frame`, which fills a `Vec`, takes more than the marker walk. The JSON splits are counted against serde_json and against sonic-rs, which is the faster of the two. One record at a time a hand loop does less, [under where alternatives win](#where-alternatives-win). See [stream splits against hand-written code](benchmarks.md#stream-splits-against-hand-written-code).

## Against ripgrep

On lines already in memory, grippo parses an anchored pattern sooner than `rg -c` can read the file and count the matches, and on an unanchored pattern the two take about the same time. They do different work: grippo rejects an anchored line from its first few bytes and writes every field of a match, and rg runs the regex over the whole file. See [against ripgrep](benchmarks.md#against-ripgrep).

## Scrubbing

A line with no rule's keyword in it is the cheapest to scrub. A line with keywords that trigger extra rule checks costs more even when nothing needs redacting. See [scrubbing a line](benchmarks.md#scrubbing-a-line).

## Whole workloads

Scrubbing is most of the work in a syslog receiver, and in a JSON loader typing and building the row costs more than parsing it. See [whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions) for each workload.

## Metrics

If a grok pattern runs on `regex` when you expected native steps, `grippo_parse_tier_total{parser, tier}` (with the `metrics` feature) shows it. It counts each record by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. `Grok::explain` says why a pattern stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` is off by default. On a pattern with native steps it runs every `n`th line on the regex as well, and `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which is a bug to report. Each sampled line is timed both ways, and when the steps take more than twice the regex's time (averaged over 16 samples or more) the parser runs the regex first.

See the [driver's counters](parse.md) and the [matcher's](strmatch.md).

## Where alternatives win

Something else takes less than grippo on these jobs. CPU is instructions. The first three are on [real logs](#the-logs). [Case by case](benchmarks.md#where-alternatives-win-case-by-case) has the counts and where the cost goes.

| Job | How much | Use instead |
| --- | --- | --- |
| Read CSV, one of two files (`campaigns`) | 1.5x the time, 1.1x less CPU | the csv crate |
| Filter Suricata events with a CEL expression | 1.1x the time, 1.2x the CPU | sonic-rs reads that stop at the first false term. Reading every field in one `get_many` takes 1.4x grippo's time |
| Split lines, one record a call | 1.4x the CPU, about the same time | a `memchr` loop, or grippo in chunks, which is 1.5x faster than the loop |
| Split counted frames or MessagePack, one record a call | 1.3x to 1.5x the CPU | a hand-written loop, or grippo in chunks |
| Split lines on arm64 | 1.2x the CPU | a `memchr` loop |
| Split a JSON text sequence | 10x the CPU | a `memchr` split, if you don't need where each value ends |
| Read CSV records of about 9 bytes | up to 1.1x the cycles | the csv crate |
| Write a record as JSON | up to 1.8x the CPU | serde_json or sonic-rs, if you already hold a tree |
| Read NDJSON and write it again | 1.1x to 1.8x the CPU | sonic-rs |
| Look for one kind of key in a JSON record of 185 keys | 7.6x the CPU | two `memmem` passes |
| Read an epoch that is already a number | up to 1.1x the CPU | jiff |
| Pick from 986 CEL rules when the first field settles it | up to 1.3x the CPU | `HashMap` lookups |
| Build those rules and ask once | 4.2x the CPU | `HashMap`s |
| Build the bundled scrubber for one line | 9.5x the CPU | keep one scrubber |
| Build a list of three grok patterns for one line | 1.6x the CPU | the regex crate, or keep the list |
| Read 64 lines that aren't UTF-8 with a new grok parser | 1.3x the CPU | the regex crate |
| Run a regex that has no typed plan | up to 1.1x the CPU | the regex crate |
| Python: read an ISO 8601 time | 1.9x the time | `datetime.fromisoformat` |
| Python: split a stream | 1.1x to 1.6x the time | `readlines` |
| Python: filter a dict with a CEL expression | 1.3x to 1.4x the time | a Python condition |
| Python: find a clock time near the start of a line | 1.4x the time | `re` |

## Building a grok list once

A list built from text and used once takes more instructions than the regex crate. `cold-list` builds three sshd patterns and parses a line in 19.4M against 11.9M, with nine tenths of it in `GrokBuilder::build`. A lone stock format skips most of that: `cold-5424` takes 1.73M against 2.69M.

Callgrind's inclusive costs on `cold-list`, which overlap, name the stages the regex crate has no match for: 5.5M in `fancy_regex::Regex::new_options`, which builds each lookaround pattern, 6.7M building the list's combined regex and 6.4M in `regex_syntax::parse`.

Lowering read each field's regex through a fresh parse at every step. Parsing it once for the process took 30.5% off `cold-list` (29.3M to 20.4M), 17.8% off `cold-5424` and 20.3% to 26.3% off the foreign rows. A fresh process saves less because it parses each field once: 24.6% on `cold-list`, 17.3% on `cold-5424` and 6.0% to 10.9% on the foreign rows.

`cold-foreign-*` builds a big stock pattern and reads 128 real lines of other products' logs that it misses. The regex crate's column counts its build from the expanded text, not the expansion. The figures are the rows of those names on [the release page](success-table.md).

| Pattern | grippo | regex crate |
| --- | --- | --- |
| `^%{SYSLOGLINE}$` | 14.5M | 4.4M |
| `%{COMBINEDAPACHELOG}` | 14.0M | 8.9M |
| `^%{COMBINEDAPACHELOG}$` | 16.8M | 6.8M |
| `%{HTTPD_ERRORLOG}` | 23.8M | 14.0M |
| `^%{HTTPD_ERRORLOG}$` | 32.7M | 13.8M |

The first line the regex is asked about is the 33rd, and the needs tables are built on the 73rd. That build is the first-ask cost on the anchored rows. It adds about 7M to the syslog and combined rows and 15.4M to the error row. The unanchored rows don't move between 64 and 200 lines, so no engine is bought in that range.

Building each lookaround pattern on fancy-regex when its first record needs it would take that 5.5M off `cold-list` and leave the loop rows alone. It would move a pattern fancy-regex refuses from failing the build to failing a record, which a test pins, so it waits on a decision.

## How grippo gets there

grippo breaks a regex or grok pattern into typed primitives, one per sub-pattern, so a timestamp or IP check can stop at the end of its field however long the line is. The ideas below are used everywhere they fit:

- Try the cheap thing first. A grok parser runs its steps from the start of the line before the DFA.
- Compile what you can. `grok!` and the stock formats write each pattern as straight-line Rust at build time. An anchored syslog hit takes about an eighth of the instructions of the regex crate reusing its capture locations.
- Read once. JSON and XML are walked once and each field written as it's reached, with no value tree and no second parse.
- Read wide. Strings, brackets, class runs and digits are read 8, 16, 32 or 64 bytes a step.
- Allocate nothing on a miss. A grok miss makes no malloc.
- Pay for a plan only once it pays back. A literal set plans the bucket order of its Teddy search (aho-corasick's SIMD matcher for small word sets) after 32 KiB of search.

See [every technique](benchmarks.md#techniques) with the code it replaced and its measured gain.

## Method

Every figure under [How fast](#how-fast) comes from `scripts/how_fast.py` on one pinned core of one host, and [how-fast.tsv](data/how-fast.tsv) names the revision each row ran on. Both arms run in turn at the same number of iterations, and one run gives both the elapsed time and the user instructions (`instructions:u`). Each repeat gives a ratio and a figure is the median of 7. Each rival is built once and reuses its buffers, unless building it is the job. It has to give the same answers on every line, and a pair that doesn't is not counted. The run stops if one pair can't be counted.

The build is the [tuned build](build-optimisation.md) (release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ) without PGO or BOLT. The regex crate runs on its default features, and fancy-regex shares grippo's build of regex-automata, which saves it at most 5%. Everything is x86_64 apart from the arm64 rows under [where alternatives win](#where-alternatives-win), counted with `/usr/bin/time -l` the same way. CI runs the NEON paths' tests under emulation. grippo is a library so your binary's build decides how fast it runs.

Between two builds of grippo we compare instructions, because a count repeats from run to run where elapsed time moves with the CPU. See [the job-by-job table](benchmarks.md#against-what-youd-otherwise-use-job-by-job) for elapsed times, other builds, the revision and date of the run, the history of each result and the commands to rerun them.

## When to count cycles

An instruction count misses a load that waits on a store. A record written in 8-byte parts and read back by one 32-byte copy waits about 13 cycles. A parser does this in three ways. It builds a field and then pushes a copy onto the list. It passes a one-byte error beside its value through `?`. Or it copies short input and reads it back wider. The fixes are to make room and write each field in place, keep the error apart from the value and load short input where it lies.

So count cycles too when a change alters how records or fields are handed over: `scripts/bench_optimised.py instr_csv --instructions --side --base REV --pin 0 --features format-csv`. It prints cycles and branch misses an iteration for each build, and on an Intel core the held loads (`ld_blocks.store_forward`) with the most they can cost. The event also counts some loads that didn't wait, so the cycles decide. Run it on an idle host.

A bench that loops over a small corpus lets the CPU learn its branches. A change that cost 6% more cycles on one looped 320-line NDJSON chunk was level over 419,840 records read once, so settle a small loss on records that don't repeat.

## The harness

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work and setup stayed out of the count. Each row records how noisy the CPU was.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

See the [release comparison](success-table.md) for how this release moved against the last.
