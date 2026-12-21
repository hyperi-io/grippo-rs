# Performance

grippo takes fewer instructions than the code you'd otherwise write or pull in, from about 1.2 times fewer reading HTTP headers to about 38 times fewer running a stock grok pattern against the grok crate. The jobs where an alternative still wins are under [where alternatives win](#where-alternatives-win). Every figure is x86_64, measured as [method](#method) says. The README's [how fast table](../README.md#how-fast) is the headline. See [benchmarks.md](benchmarks.md) for the individual comparisons and their history.

## How fast

The chart shows the average for each job and alternative, as how many times fewer instructions grippo takes (the geometric mean across the job's rows, on the [tuned build](build-optimisation.md) without [PGO or BOLT](build-optimisation.md#profile-guided-builds-and-bolt)). The table groups those results by job.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of instruction savings by job and alternative on a log axis: grippo takes no more instructions than the alternative on every job shown, from level on the crates it wraps to about 38 times fewer than the grok crate" src="img/how-fast-light.svg">
</picture>

The README summary rounds those ratios into CPU savings by job:

| Job | grippo uses |
| --- | --- |
| Grok patterns | about 3x less than regex, over 20x less than the grok crate |
| Regex and word lists | about 2x less CPU than regex and aho-corasick |
| Timestamps | 2x to 3x less CPU than jiff and chrono |
| Log formats and streams | up to 14x less CPU than csv and serde_json |
| CEL filters | about 2x less CPU than hand-written filter code |

<details>
<summary>Instruction savings by job and alternative, largest first</summary>

| Job | Against | Fewer instructions |
| --- | --- | ---: |
| Run a stock grok pattern (`^%{NAME}$`) | the `grok` crate | 37.8x |
| Run a grok pattern | the `grok` crate | 20.3x |
| Read W3C log lines | the csv crate | 14.4x |
| Test an address against a list of networks | a hand-written matcher that parses CIDRs per call | 11.9x |
| Filter JSON records with a CEL expression | the cel crate's interpreter | 7.5x |
| Split a stream into records | serde_json | 6.0x |
| Read CSV | the csv crate | 5.5x |
| Run a stock grok pattern (`^%{NAME}$`) | regex `captures` | 3.6x |
| Write parsed fields as JSON | serde_json `Value` built by hand | 3.5x |
| Parse a timestamp | chrono | 3.5x |
| Split a stream into records | rmp-serde | 2.8x |
| Run a grok pattern | regex `captures` | 2.6x |
| Parse a timestamp | jiff | 2.3x |
| Run a list of grok patterns | one regex a pattern | 2.3x |
| Find any of a word list | a regex alternation | 2.3x |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | 2.1x |
| Find any of a word list | aho-corasick | 1.9x |
| Match a regex | the regex crate | 1.8x |
| Pick a matching CEL rule (`first` and `matching`) | hand-written sonic-rs reads and `HashMap` lookups | 1.7x |
| Read a decimal number | `str::parse` | 1.7x |
| Read a user agent | ua-parser | 1.2x |
| Read HTTP headers (no body) | httparse | 1.2x |
| Read INI, TOML, MessagePack or protobuf | the crate grippo wraps for each | about 1x |

</details>

Jobs where a hand-written loop does less work than grippo, such as framing one record at a time, average under 1x and aren't in the table. They're under [where alternatives win](#where-alternatives-win).

## Grok

A grok pattern takes about 2.6 times fewer instructions than the regex crate's `captures` and about 20 times fewer than the grok crate. A stock format in its anchored spelling (`^%{NAME}$`) runs as compiled code and takes about 3.7 times fewer than `captures` and 38 times fewer than the grok crate. A list of grok patterns takes about 2.3 times fewer than one regex a pattern.

Compiled stock formats beat a DFA in front of PCRE2-JIT on a hit. PCRE2-JIT run alone beats them on a hit, and on a late miss for the firewall deny line. See [the PCRE2-JIT comparison](benchmarks.md#compiled-stock-formats-against-pcre2-jit).

A profile-guided build trained on your own lines takes more off a grok line, most on the step interpreter. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt).

## Word lists

A literal set takes about 1.9 times fewer instructions than aho-corasick and 2.3 times fewer than a regex alternation. grippo starts reordering the words after 32 KiB of searching and improves the order again after 1 MiB, so reuse a set across searches and later ones take fewer instructions. The order you wrote the words in then stops mattering to a miss ([a literal set in any order](benchmarks.md#a-literal-set-in-any-order)).

### Building on demand

grippo delays building its faster engine on a short search, and a long input can justify building it early, so a one-off job usually skips the build. The [cold-job rows and what each build costs](benchmarks.md#building-on-demand) are in benchmarks.md.

## JSON

`json::Paths` reads a few named fields without building a value tree ([JSON fields from small records](benchmarks.md#json-fields-from-small-records)). Writing parsed fields as JSON takes about 3.5 times fewer instructions than building a serde_json `Value` by hand. A record whose root never closes is rejected after one scan of its brackets, so a truncated line costs far less than a failed parse.

## XML

`xml::Paths` takes selected fields from an XML document and skips the subtrees outside the paths it was asked for. The full `xml` parser checks UTF-8, matching tags and references and writes every field. See [XML readers compared](benchmarks.md#xml-readers-compared).

## CEL filters

A filter on a CEL expression takes about 7.5 times fewer instructions than the cel crate's interpreter, and runs up to 24 times as fast. It takes about 2 times fewer than hand-written sonic-rs reads. A [lowered](grok.md#what-lowers-to-native-steps) string `==` takes about 1.5 times fewer than a hand-written read and compare. A `ProgramSet` of 986 rules picks a match with about 1.7 times fewer instructions than a hand-written loop of two sonic-rs reads and two `HashMap` lookups, for `first` (stop at the first match) and `matching` (collect every match) alike. More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

Name the parsers in `ParsePlan` when you know the input formats. `auto` checks each line's signature and `auto*` also examines every value a parser writes, so keep `auto*` for nesting you don't know. The detector tests the start of a line against the anchored markers first, so a line nothing claims is cheap to reject. See [the driver](benchmarks.md#the-driver).

## Timestamps

On CLF log timestamps grippo takes about 6 times fewer instructions than jiff, and across its time formats about 2.3 times fewer than jiff and 3.5 times fewer than chrono. jiff takes fewer on numeric epochs, where `parse_value` takes about 7% more instructions on an integer and 1% more on a float. See [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

CSV takes about 5 times fewer instructions than the csv crate, W3C log lines about 14 times fewer (and level with a hand-written split), and HTTP headers without a body 1.2 times fewer than httparse. INI, TOML, MessagePack and protobuf stay within 3% of the crates they wrap. The key=value parser takes multi-byte delimiters (`a::1 | b::2`), and the syslog reader's Cisco forms are off by default because they cost extra instructions when switched on. See [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

## Stream splits against hand-written code

In chunks of 320 records, `frame_each` (which hands each record to a closure rather than filling a `Vec`) takes 1.2 to 1.35 times fewer instructions than a hand-written loop for LF, NUL and checked octet-counted framing, and 3% fewer than a MessagePack marker walk. MessagePack through `frame`, which fills a `Vec`, takes more than the marker walk. The JSON splits take about 5.4 times fewer instructions than serde_json, and MessagePack about 2.8 times fewer than rmp-serde. One record at a time a hand loop does less, [under where alternatives win](#where-alternatives-win). See [stream splits against hand-written code](benchmarks.md#stream-splits-against-hand-written-code).

## Against ripgrep

On lines already in memory, grippo parses an anchored pattern sooner than `rg -c` can read the file and count the matches, and on an unanchored pattern the two take about the same time. They do different work: grippo rejects an anchored line from its first few bytes and writes every field of a match, and rg runs the regex over the whole file. See [against ripgrep](benchmarks.md#against-ripgrep).

## Scrubbing

A line with no rule's keyword in it is the cheapest to scrub. A line with keywords that trigger extra rule checks costs more even when nothing needs redacting. See [scrubbing a line](benchmarks.md#scrubbing-a-line).

A line holding terminal colour codes costs about 2.9 times a plain one: `text-coloured` takes 74,807 instructions a line against 25,722 for `text-plain`, down from 106,016 (4.1 times). The secret and PII layers read it through a shadow with each code dropped, then with each code blanked, and every shadow reuses one read of the codes. What's left, from Callgrind on W3's `scrub-coloured` arm:

- The second read of the secret rules, the regexes and keyword scans run again over the blanked shadow (about 9M of the 36.6M a batch the colour adds). Dropping that read is not safe as is: a rule that ends a value at a blank, as the generic API key rule does, matches only where a code next to punctuation became blanks.
- The text layer reading keys a code wraps, in `pair_spans`, `key_len`, `code_len` and `separator_end` (about 8M). Reading it through the dropped shadow, as the other layers do, would take most of that.
- Building the shadows and their allocations (about 4M).

Rows still more than 1% over their base, after three tries each:

- The `net-json-*` rows that run a command rule, +0.95% to +1.50% against 88f206f3e (`net-json-command-warm` +1.50%). A command rule changes the JSON line, so the PII layer's shadows can't reuse the secret layer's read of its escapes and read it again. `net-json-none-warm`, with no command rule, gains 8.6%.
- Against 0.5.6, from the 0.5.7 to 0.5.9 leak fixes: `json200-clean` +4.17% (26,518 against 25,456) and `text-url-password` +3.84% (44,142 against 42,510). `field-path`, `argument-words` and `text-typographic` don't run on 0.5.6's bench, so they have no figure against it.
- W4's `copy` arm, +2.56% against 88f206f3e, 23,286 instructions a batch of 909,558. It runs no scrub code, but its loop is one closure with the scrub arms, which points at how that closure compiled. No profile confirms it yet.
- Against 9eb489325, from the leak fixes the leak generator drove, after two tries: `text-url` +3.87% (49,015 against 47,190), `text-keyword-dense` +2.73%, `net-json-none-warm` +2.72%, `json1k-clean` +2.60%, `net-use-none-warm` +2.21% and `field-path` +2.14%. The text rows pay for reading a key back past a terminal code JSON held in a string writes. `json1k-clean` and `field-path` didn't move between the tries, which points at the check for a credential word before `=` or `:` in a field name. No base profile confirms that yet.

## Whole workloads

Scrubbing is most of the work in a syslog receiver, and in a JSON loader typing and building the row costs more than parsing it. See [whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions) for each workload.

## Metrics

If a grok pattern runs on `regex` when you expected native steps, `grippo_parse_tier_total{parser, tier}` (with the `metrics` feature) shows it. It counts each record by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. `Grok::explain` says why a pattern stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` is off by default. On a pattern with native steps it runs every `n`th line on the regex as well, and `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which is a bug to report. Each sampled line is timed both ways, and when the steps take more than twice the regex's time (averaged over 16 samples or more) the parser runs the regex first.

See the [driver's counters](parse.md) and the [matcher's](strmatch.md).

## Where alternatives win

An alternative still takes fewer instructions on a single-use regex build, on framing one record at a time against a minimal hand loop, on writing a record as JSON against a serde_json or sonic-rs tree, on a record's top-level keys against a `memmem` prefilter, and on numeric epoch timestamps against jiff.

Regexes and word lists

- A single-use PCRE-style key=value regex on one line costs more to build and search than the regex crate does ([building on demand](benchmarks.md#building-on-demand)).
- Two word-list rows trail the regex crate by under 1%.

Grok

- A short job over lines only the regex can read takes more instructions than the regex crate. `cold-5424-stray` builds `^%{SYSLOG5424LINE}$` and reads 64 lines that end in a byte that isn't UTF-8. It takes 7.21M instructions against 5.45M for the regex crate, down from 40.4M when the needs tables built on the 33rd line.
- The rest is the regex's own DFA. The count jumps 4.1M between 16 and 32 lines where it buys it, and each line before that takes about 56K against about 35K after. The same lines in a loop (`rfc5424-stray`) take 34,733 instructions a line against 34,595. Buying the lazy DFA before the dense one left the count within 0.1% from 8 to 20,000 lines.

Formats and streams

- One record at a time through `frame_each`, grippo takes about 1.3 to 1.4 times the instructions of a hand-written LF, NUL or checked octet-counting loop, and about 1.7 times a MessagePack marker walk. NDJSON lines of about 560 bytes, one a call, take about 1.8 times a `memchr` loop. The cap, `\r` and byte order mark checks cost about 6 instructions a call. Most of the rest is finding the plan's kernel and the state on entry, about 35 a call, and MessagePack running its general scanner. Per record, grippo ties or wins.
- NDJSON lines averaging about 510 bytes, 320 a call, take about 1.05 times the instructions of a hand-written `memchr` loop that sums their lengths through `frame`, which fills a `Vec`, and the same as a `memchr` loop that fills a `Vec` too. Through `frame_each` they take 0.91 times. On x86_64 a buffer whose first line is 256 bytes or more is searched 256 bytes a test, and shorter lines such as syslog's are masked 64 bytes a block. aarch64 masks every line 64 bytes a block.
- On arm64, the LF split takes about 1.2 times the instructions of a hand-written `memchr` loop, on short syslog lines and on NDJSON lines alike. NEON has no movemask, so each 64-byte block's mask takes pairwise adds.
- A device read takes about 4% more instructions than ua-parser.
- Protobuf against prost-reflect takes about 6% more cycles and 1% fewer instructions.
- `Fields::write_json` takes about 1.1 to 2.2 times the instructions of `serde_json::to_string` over a tree (0.9 on small JSON records) and 1.2 to 2.3 times sonic-rs's. Reading NDJSON and writing it takes about 1.9 to 2.1 times a sonic-rs round trip and 0.8 to 0.9 times serde_json's.

JSON keys

- `KeyIndex::read` of a 185-member record takes 36,886 instructions, 7.7 times the 4,820 of two `memmem` passes for a `_` key and a `\u`, and 21% under a sonic-rs `skip` (46,521). About 200 instructions a member are left, half in the member loop. The [rows and what is left](benchmarks.md#json-keys-against-a-prefilter) are in benchmarks.md.

Timestamps

- `parse_value` takes about 7% more instructions than jiff on an integer epoch and 1% more on a float.

The Python binding

- `LiteralSet` takes 2% to 8% more instructions than the aho-corasick build it replaced when it folds case or checks word boundaries, and 3.5% more at 300 literals. Plain sets of 4 and 64 literals take 4% and 15% fewer. The cost is in the iterator around the scan, not the scan.
- Against Python's standard library, an ISO 8601 time takes about 2.0 times as long as `datetime.fromisoformat`, and splitting a stream about 1.7 times as long as `readlines`. Both are the call into Rust and the result object, not the work. The full table is on [the Python page](python.md#how-fast).

Elapsed time can rank differently from instructions on short inputs. See [elapsed time on a quiet host](benchmarks.md#elapsed-time-on-a-quiet-host).

## Building a grok list once

A list built from text and used once takes more instructions than the regex crate. `cold-list` builds three sshd patterns and parses a line in 20.4M against 12.0M (22.2M in a fresh process), and Callgrind puts 18.6M of its 21.0M in `GrokBuilder::build`. A lone stock format skips most of that: `cold-5424` takes 1.75M against 2.73M.

Callgrind's inclusive costs on `cold-list`, which overlap, name the stages the regex crate has no match for: 5.5M in `fancy_regex::Regex::new_options`, which builds each lookaround pattern, 6.7M building the list's combined regex and 6.4M in `regex_syntax::parse`.

Lowering read each field's regex through a fresh parse at every step. Parsing it once for the process took 30.5% off `cold-list` (29.3M to 20.4M), 17.8% off `cold-5424` and 20.3% to 26.3% off the foreign rows. A fresh process saves less because it parses each field once: 24.6% on `cold-list`, 17.3% on `cold-5424` and 6.0% to 10.9% on the foreign rows.

`cold-foreign-*` builds a big stock pattern and reads 128 real lines of other products' logs that it misses. The regex crate's column counts its build from the expanded text, not the expansion.

| Pattern | grippo | regex crate |
| --- | --- | --- |
| `^%{SYSLOGLINE}$` | 14.5M | 4.4M |
| `%{COMBINEDAPACHELOG}` | 13.9M | 9.0M |
| `^%{COMBINEDAPACHELOG}$` | 16.7M | 6.9M |
| `%{HTTPD_ERRORLOG}` | 23.6M | 14.2M |
| `^%{HTTPD_ERRORLOG}$` | 32.5M | 14.0M |

The first line the regex is asked about is the 33rd, and the needs tables are built on the 73rd. That build is the first-ask cost on the anchored rows. It adds about 7M to the syslog and combined rows and 15.4M to the error row. The unanchored rows don't move between 64 and 200 lines, so no engine is bought in that range.

Building each lookaround pattern on fancy-regex when its first record needs it would take that 5.5M off `cold-list` and leave the loop rows alone. It would move a pattern fancy-regex refuses from failing the build to failing a record, which a test pins, so it waits on a decision. That would leave `cold-list` at about 14.8M against the regex crate's 12.0M.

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

The figures on this page are from the latest `scripts/how_fast.py` run, every pair counted on one pinned core. A figure is `instructions:u` an iteration, and a ratio over 1 means grippo takes fewer. The build is the [tuned build](build-optimisation.md) (release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ) without PGO or BOLT. Everything is x86_64 apart from the arm64 rows under [where alternatives win](#where-alternatives-win), counted with `/usr/bin/time -l` the same way. CI runs the NEON paths' tests under emulation. grippo is a library so your binary's build decides how fast it runs.

We count instructions because a count repeats from run to run where elapsed time moves with the CPU. See [the job-by-job table](benchmarks.md#against-what-youd-otherwise-use-job-by-job) for elapsed times, other builds, the revision and date of the run, the history of each result and the commands to rerun them.

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work and setup stayed out of the count. Each row records how noisy the CPU was.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

See the [release comparison](success-table.md) for how this release moved against the last.
