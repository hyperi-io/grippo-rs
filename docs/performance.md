# Performance

grippo takes less CPU than the code you'd otherwise write or pull in on most jobs. The ones where an alternative still wins are under [where alternatives win](#where-alternatives-win). Every figure is x86_64, measured as [method](#method) says. The README's [how fast table](../README.md#how-fast) is the headline. See [benchmarks.md](benchmarks.md) for the individual comparisons and their history.

## How fast

Every row here runs on real logs that you can fetch with one command and check: `python3 scripts/corpus_fetch.py`. The chart shows how many times faster grippo runs each job than the alternative. The dot is the middle case, where half the cases gain more and half less, and the line runs from the lowest case to the highest. The build is the [tuned build](build-optimisation.md) without [PGO or BOLT](build-optimisation.md#profile-guided-builds-and-bolt).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of how many times faster grippo runs by job and alternative on a log axis: each dot is the middle case and its line the range of the cases, from jobs where the alternative can win to stock grok patterns on lines they don't match, against the grok crate" src="img/how-fast-light.svg">
</picture>

Each figure below, as in the README, is one case: the pattern and log where grippo gains most time, of those with at least 2,000 lines. How much less CPU it uses is the count of instructions in that same case. For grok it's a line that matches. The middle case and the range of every job are in the table under it.

| Job | grippo uses |
| --- | --- |
| Grok patterns | 3.0x less CPU than regex on a line that matches, up to 8.0x on a stock format. Against the grok crate, 1.5x less on a line that matches and 73.4x on one that doesn't |
| Regex and word lists | 1.6x less CPU than regex on a pattern, 2.3x less on a word list, and 1.5x less than aho-corasick |
| Timestamps | 1.9x less CPU than jiff (up to 4.9x) and 3.0x less than chrono (up to 6.6x) |
| Log formats and streams | 4.9x less CPU than serde_json to split a JSON stream (up to 8.2x), 2.7x less than sonic-rs |
| CEL filters | 6.9x less CPU than the cel crate's interpreter on real logs, up to 9.0x |

<details>
<summary>Every job and alternative: the top case, the middle and the range, largest middle first</summary>

| Job | Against | Fewer instructions | Across its cases | Fewer cycles |
| --- | --- | ---: | ---: | ---: |
| Run a stock grok pattern (`^%{NAME}$`), on a line it doesn't | the `grok` crate | 162x | 27.9x to 365x | 240x |
| Run a grok pattern, on a line it doesn't | the `grok` crate | 73.4x | 3.5x to 1525x | 123x |
| Read small W3C logs | the csv crate | 21.7x |  | 16.3x |
| Filter JSON records with a CEL expression | the cel crate's interpreter | 9.3x | 1.1x to 17.8x | 12.5x |
| Read small CSV files | the csv crate | 8.9x |  | 6.6x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it matches | the regex crate's captures | 7.3x | 6.3x to 8.0x | 9.9x |
| Filter real JSON records with a CEL expression | the cel crate's interpreter | 6.9x | 4.8x to 9.0x | 9.0x |
| Split a stream into records | serde_json | 5.5x | 3.7x to 8.7x | 4.9x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it matches | the `grok` crate | 4.4x | 3.9x to 5.3x | 5.7x |
| Write parsed fields as JSON | serde_json `Value` built by hand | 3.9x | 3.8x to 5.3x | 4.8x |
| Split a stream into records | rmp-serde | 3.3x | 2.2x to 3.5x | 2.6x |
| Run a grok pattern, on a line it matches | the regex crate's captures | 3.1x | 2.3x to 3.7x | 3.0x |
| Parse a timestamp | chrono | 3.0x | 1.3x to 6.6x | 3.8x |
| Run a list of grok patterns | a `RegexSet`, then one regex | 2.8x | 1.3x to 4.3x | 3.6x |
| Split a stream into records | sonic-rs | 2.7x | 2.3x to 3.0x | 3.6x |
| Find any of a word list | a regex alternation | 2.3x | 1.0x to 7.3x | 2.4x |
| Match a regex | the regex crate | 2.3x | 1.0x to 4.3x | 1.6x |
| Parse a timestamp | jiff | 2.1x | 0.9x to 5.7x | 1.9x |
| Test an address against a list of networks | a hand-written loop over prepared rules | 2.0x | 1.1x to 3.1x | 1.9x |
| Read W3C log lines | the csv crate | 1.8x |  | 1.5x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it doesn't | the regex crate's captures | 1.8x | 1.4x to 2.5x | 2.0x |
| Run a grok pattern, on a line it doesn't | the regex crate's captures | 1.8x | 1.0x to 6.8x | 2.2x |
| Run a grok pattern, on a line it matches | the `grok` crate | 1.8x | 1.6x to 2.3x | 1.5x |
| Read CSV | the csv crate | 1.8x |  | 1.6x |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | 1.6x | 1.0x to 12.1x | 1.4x |
| Read a user agent | ua-parser | 1.6x | 1.1x to 1.7x | 1.7x |
| Read a decimal number | `str::parse` | 1.5x | 1.2x to 3.0x | 1.5x |
| Pick a matching CEL rule (`first` and `matching`) | hand-written sonic-rs reads and `HashMap` lookups | 1.5x | 0.8x to 4.8x | 1.5x |
| Find any of a word list | aho-corasick | 1.5x | 1.1x to 3.8x | 2.2x |
| Read HTTP headers (no body) | httparse | 1.4x |  | 1.5x |
| Filter real JSON records with a CEL expression | hand-written sonic-rs reads | 1.4x | 1.1x to 1.6x | 1.3x |
| Read W3C log lines | a hand-written split | 1.4x |  | 1.0x |
| Read INI, TOML, MessagePack or protobuf | the crate grippo wraps for each | 1.0x |  | 1.0x |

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

An alternative still takes less CPU on a regex, scrubber or `ProgramSet` built and used once, on a CEL filter read with `eval` that could stop at its first term, on framing one record at a time against a minimal hand loop, on a JSON text sequence against a `memchr` split, on writing a record as JSON against a serde_json or sonic-rs tree, on a record's top-level keys against a `memmem` prefilter, and on numeric epoch timestamps against jiff.

Regexes and word lists

- A PCRE-style comma-list regex built and run on one line takes 0.7% more instructions than the regex crate ([building on demand](benchmarks.md#building-on-demand)).
- A lazy PCRE-dialect pattern ending in `$` takes 2.8% more than the regex crate, 979 instructions against 952 (`x-pcre-line-end-lazy-for`).
- Counting the captures of a pattern that can match empty text takes 8% more instructions than the regex crate (`x-empty-captures-count`).
- A [chain](strmatch.md#chains) takes more than the regex crate through `grippo::regex` where its run meets a character of three bytes or more that its class may not hold, where its starts keep failing on a short text, and in `is_match` on letters past ASCII. For the figures, see [what costs more](regex.md#what-costs-more).
- One word-list row trails the regex crate by under 1%.
- A `StrMatcher` on a pattern the regex engine runs takes about 30 instructions more a `find` than the regex crate and 17 more an `is_match`, to pick its plan and engine. It shows on a short search: `^\d+\.\d+\.\d+\.\d+ .* \d+$` takes 341 instructions an access log line against 312, and `(?:Mozilla|Opera)/\d\.\d+ .*(?:Windows|Linux)` 1,410 against 1,380.
- [`grippo::regex`](regex.md#what-costs-more) on a pattern the regex engine runs takes more instructions than the regex crate, for the pick between a plan and the engine at each call. The medians over texts of 0 to 256 bytes, with a match and without:
  - `find` 2.0% and 2.1%, `find_iter` 1.6% and 6.0%, `split` 1.2% and 2.5%.
  - `captures` 5.9% and 7.8%, `captures_iter` 3.5% and 9.1%.
  - `replace_all` 3.1% on a text with no match, and 4.7% there when the replacement has groups.
- `grippo::regex` on a set of literals takes up to 3.6% more through `find_iter` where the text has no match and 3.4% more through `captures` where it has one. Compiling a tiny pattern such as `x*` takes up to 2% more.

Grok

- A short job over lines only the regex can read takes more instructions than the regex crate. `cold-5424-stray` builds `^%{SYSLOG5424LINE}$` and reads 64 lines that end in a byte that isn't UTF-8. It takes 6.77M instructions against 5.40M for the regex crate, down from 40.4M when the needs tables built on the 33rd line.
- The rest is the regex's own DFA. The count jumps 4.1M between 16 and 32 lines where it buys it, and each line before that takes about 56K against about 35K after. The same lines in a loop (`rfc5424-stray`) take 34,518 instructions a line against 34,387. Buying the lazy DFA before the dense one left the count within 0.1% from 8 to 20,000 lines.

Formats and streams

- One record at a time through `frame_each`, grippo takes about 1.3 to 1.4 times the instructions of a hand-written LF, NUL or checked octet-counting loop, and about 1.5 times a MessagePack marker walk. NDJSON lines of about 560 bytes, one a call, take about 1.4 times a `memchr` loop. The cap, `\r` and byte order mark checks cost about 6 instructions a call. Most of the rest is finding the plan's kernel and the state on entry, about 35 a call, and MessagePack running its general scanner. Per record, grippo ties or wins.
- NDJSON lines averaging about 510 bytes, 320 a call, take about 0.99 times the instructions of a hand-written `memchr` loop that sums their lengths through `frame`, which fills a `Vec`, and 0.93 times a `memchr` loop that fills a `Vec` too. Through `frame_each` they take 0.91 times. On x86_64 a buffer whose first line is 256 bytes or more is searched 256 bytes a test, and shorter lines such as syslog's are masked 64 bytes a block. aarch64 masks every line 64 bytes a block.
- On arm64, the LF split takes about 1.2 times the instructions of a hand-written `memchr` loop, on short syslog lines and on NDJSON lines alike. NEON has no movemask, so each 64-byte block's mask takes pairwise adds.
- NDJSON through `frame_each` in chunks takes fewer instructions than a `memchr` loop and about 9% more cycles.
- A JSON text sequence takes about 10 times the instructions of a `memchr` split at RS, which doesn't find where each value ends.
- A CSV file of records of about 9 bytes takes up to 1.1 times the csv crate's cycles.
- `Fields::write_json` takes about 1.8 times the instructions of `serde_json::to_string` over a tree on whole XML documents, 0.7 to 1.0 times on the other sets, and 1.0 to 1.9 times sonic-rs's. Reading NDJSON and writing it takes about 1.1 to 1.8 times a sonic-rs round trip and 0.5 to 0.6 times serde_json's.

CEL

- `eval` and `outcomes` read every field a filter names before they test one, since they tell false from an error. On a wide record a filter of several terms can then take more instructions than hand-written sonic-rs reads that stop at the first false term. Of our two real logs, the endpoint records lose and the Filebeat ones win. `matches` stops as those reads do and is ahead of them on both ([the figures](benchmarks.md#techniques)).
- Against a `ProgramSet` of 986 rules, hand-written code that looks up the first field and stops at a hit takes less than `matching` on the two records where that field hits, and less than `first` on the one where it also comes first. Reading both fields in one `get_many` pass takes less on a record cut off partway. The set takes less on every other record we count.
- A `ProgramSet` of 986 rules built and asked once takes 5.0M instructions, against 1.2M for two `HashMap`s built by hand from the same text.

Scrubbing

- Building `Scrubber::bundled()` and scrubbing one line takes 407M instructions, against 43M for a hand-written literal gate over the same rules and 239M for a `RegexSet` over them. Neither hand arm checks an entropy floor, an allowlist or PII.

JSON keys

- `KeyIndex::read` of a 185-member record takes 36,807 instructions, 7.6 times the 4,820 of two `memmem` passes for a `_` key and a `\u`, and 21% under a sonic-rs `skip` (46,536). About 200 instructions a member are left, half in the member loop. The [rows and what is left](benchmarks.md#json-keys-against-a-prefilter) are in benchmarks.md.

Timestamps

- `parse_value` takes about 6% more instructions than jiff on an integer epoch and 1% more on a float.

The Python binding

- `LiteralSet` takes 2% to 7% more instructions than the aho-corasick build it replaced when it folds case or checks word boundaries, and 3.5% more at 300 literals. Plain sets of 4 and 64 literals take 14% and 36% fewer. The cost is in the iterator around the scan, not the scan.
- Against Python's standard library, an ISO 8601 time takes twice as long as `datetime.fromisoformat`, and splitting a stream twice as long as `readlines`. Both are the call into Rust and the result object, not the work. A batch of CSV lines takes longer than one `csv.reader` over all of them.
- A CEL filter on a dict takes 1.1 to 1.5 times the instructions of a Python function that tests the same fields, [counted from one field to 16](python.md#a-cel-filter-on-a-dict). Each field is one lookup in CPython's dict on both sides, and the call into Rust comes on top. On the raw record it takes a seventh to a fourteenth of the time of `json.loads` and that condition. The full table is on [the Python page](python.md#how-fast).

Elapsed time can rank differently from instructions on short inputs. See [elapsed time on a quiet host](benchmarks.md#elapsed-time-on-a-quiet-host).

## Building a grok list once

A list built from text and used once takes more instructions than the regex crate. `cold-list` builds three sshd patterns and parses a line in 19.4M against 11.9M, with nine tenths of it in `GrokBuilder::build`. A lone stock format skips most of that: `cold-5424` takes 1.73M against 2.69M.

Callgrind's inclusive costs on `cold-list`, which overlap, name the stages the regex crate has no match for: 5.5M in `fancy_regex::Regex::new_options`, which builds each lookaround pattern, 6.7M building the list's combined regex and 6.4M in `regex_syntax::parse`.

Lowering read each field's regex through a fresh parse at every step. Parsing it once for the process took 30.5% off `cold-list` (29.3M to 20.4M), 17.8% off `cold-5424` and 20.3% to 26.3% off the foreign rows. A fresh process saves less because it parses each field once: 24.6% on `cold-list`, 17.3% on `cold-5424` and 6.0% to 10.9% on the foreign rows.

`cold-foreign-*` builds a big stock pattern and reads 128 real lines of other products' logs that it misses. The regex crate's column counts its build from the expanded text, not the expansion.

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

Every table on this page comes from one `scripts/how_fast.py` run on one pinned core. Both arms run in turn at the same number of iterations, and one run gives both the elapsed time and the user instructions (`instructions:u`). Each repeat gives a ratio and a figure is the median of 7. Each rival is built once and reuses its buffers, unless building it is the job. It has to give the same answers on every line, and a pair that doesn't is not counted. The run stops if one pair can't be counted.

The build is the [tuned build](build-optimisation.md) (release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ) without PGO or BOLT. The regex crate runs on its default features, and fancy-regex shares grippo's build of regex-automata, which saves it at most 5%. Everything is x86_64 apart from the arm64 rows under [where alternatives win](#where-alternatives-win), counted with `/usr/bin/time -l` the same way. CI runs the NEON paths' tests under emulation. grippo is a library so your binary's build decides how fast it runs.

Between two builds of grippo we compare instructions, because a count repeats from run to run where elapsed time moves with the CPU. See [the job-by-job table](benchmarks.md#against-what-youd-otherwise-use-job-by-job) for elapsed times, other builds, the revision and date of the run, the history of each result and the commands to rerun them.

An instruction count misses a load that waits on a store. A record written in 8-byte parts and read back by one 32-byte copy waits about 13 cycles. A parser does this in three ways. It builds a field and then pushes a copy onto the list. It passes a one-byte error beside its value through `?`. Or it copies short input and reads it back wider. The fixes are to make room and write each field in place, keep the error apart from the value and load short input where it lies.

So count cycles too when a change alters how records or fields are handed over: `scripts/bench_optimised.py instr_csv --instructions --side --base REV --pin 0 --features format-csv`. It prints cycles and branch misses an iteration for each build, and on an Intel core the held loads (`ld_blocks.store_forward`) with the most they can cost. The event also counts some loads that didn't wait, so the cycles decide. Run it on an idle host.

A bench that loops over a small corpus lets the CPU learn its branches. A change that cost 6% more cycles on one looped 320-line NDJSON chunk was level over 419,840 records read once, so settle a small loss on records that don't repeat.

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work and setup stayed out of the count. Each row records how noisy the CPU was.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

See the [release comparison](success-table.md) for how this release moved against the last.
