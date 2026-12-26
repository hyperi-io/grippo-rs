# Performance

grippo takes less CPU than the code you'd otherwise write or pull in on most jobs. The ones where an alternative still wins are under [where alternatives win](#where-alternatives-win). Every figure is x86_64 unless its row says arm64, measured as [method](#method) says. The README's [how fast table](../README.md#how-fast) is the headline. See [benchmarks.md](benchmarks.md) for the individual comparisons and their history.

## How fast

Every row here runs on real logs, or for user agents on real browser strings. The repository holds some of them and `python3 scripts/corpus_fetch.py` fetches and checks the rest. The chart shows how many times faster grippo runs each job than the alternative. The dot is the median of a job's cases and the line runs from the lowest case to the highest. The build is the [tuned build](build-optimisation.md) without [PGO or BOLT](build-optimisation.md#profile-guided-builds-and-bolt).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/how-fast-dark.svg">
  <img alt="Dot plot of how many times faster grippo runs by job and alternative on a log axis: each dot is the middle case and its line the range of the cases, from jobs where the alternative can win to stock grok patterns on lines they don't match, against the grok crate" src="img/how-fast-light.svg">
</picture>

Each figure below, as in the README, is one case: the pattern and log where grippo gains most time, of those with at least 2,000 lines. How much less CPU it uses is the count of instructions in that same case, against whichever form of the alternative takes fewest. For grok it's a line that matches. The middle case and the range of every job are in the table under it.

| Job | grippo runs |
| --- | --- |
| Grok patterns | Up to 16x faster on 10x less CPU than regex, and up to 8x faster on 5x less CPU than the grok crate |
| Timestamps | Up to 5x faster on 5x less CPU than jiff, and up to 7x faster on 5x less CPU than chrono |
| Log formats and streams | Up to 14x faster on 17x less CPU than serde_json, and up to 7x faster on 7x less CPU than sonic-rs |
| CEL filters | Up to 4x faster on 3x less CPU than the cel crate's interpreter |

<details>
<summary>Every job and alternative: the top case, the middle and the range, largest middle first</summary>

| Job | Against | Top case | Its lines | Time | Middle | Range | Instructions | Middle | Range |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Run a stock grok pattern (`^%{NAME}$`), on a line it doesn't | the `grok` crate | access_anchored.grippo.late_miss vs access_anchored.grok_crate.late_miss | 4,000 | 579x | 173x | 46.7x to 579x | 369x | 107x | 27.7x to 369x |
| Run a grok pattern, on a line it doesn't | the `grok` crate | access.grippo.early_miss vs access.grok_crate.early_miss | 3,582 | 331x | 122x | 6.9x to 384x | 417x | 88.9x | 3.7x to 417x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it matches | the regex crate's captures | access_anchored.grippo.hit@zenodo-20001206-y vs access_anchored.regex_reuse.hit@zenodo-20001206-y | 11,177 | 15.6x | 11.0x | 8.8x to 15.6x | 10.3x | 9.0x | 7.0x to 10.7x |
| Run a list of grok patterns, on a line it doesn't | one regex a pattern | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/regex | 3,318 | 10.1x | 8.4x | 3.8x to 13.9x | 11.7x | 10.4x | 7.2x to 14.9x |
| Run a grok pattern, on a line it matches | the regex crate's captures | syslog.grippo.hit@zenodo-20001206-y vs syslog.regex_reuse.hit@zenodo-20001206-y | 7,957 | 8.8x | 7.1x | 1.8x to 8.8x | 6.6x | 5.6x | 3.3x to 6.8x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it matches | the `grok` crate | syslog_anchored.grippo.hit@zenodo-20001206-x vs syslog_anchored.grok_crate.hit@zenodo-20001206-x | 3,164 | 7.7x | 6.9x | 5.4x to 7.7x | 5.4x | 5.5x | 4.1x to 6.5x |
| Split a stream into records | serde_json | array@flypaper-chunk vs array@flypaper-serde-chunk | 2,737 | 13.6x | 6.4x | 3.4x to 13.6x | 16.6x | 7.9x | 4.2x to 16.6x |
| Parse a timestamp | chrono | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/chrono-0.4.46-items | 3,165 | 6.7x | 5.7x | 1.4x to 6.7x | 5.4x | 5.3x | 1.5x to 6.6x |
| Split a stream into records | sonic-rs | concat@flypaper-chunk vs concat@flypaper-sonic-chunk | 2,737 | 6.8x | 5.7x | 2.8x to 6.8x | 6.9x | 5.9x | 2.4x to 6.9x |
| Parse a timestamp | jiff | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/jiff-1.1.1-strtime | 3,165 | 5.0x | 4.2x | 1.7x to 5.0x | 4.5x | 4.5x | 1.8x to 5.7x |
| Filter JSON records with a CEL expression | the cel crate's interpreter | sessions@flypaper/lowered vs sessions@flypaper/cel-direct | 3 of 2,737 | 3.7x | 3.4x | 3.2x to 3.7x | 3.2x | 3.1x | 2.9x to 3.2x |
| Run a grok pattern, on a line it matches | the `grok` crate | syslog.grippo.hit@sotm34 vs syslog.grok_crate.hit@sotm34 | 3,908 | 4.2x | 3.3x | 1.0x to 4.2x | 3.3x | 3.0x | 1.7x to 3.3x |
| Run a list of grok patterns, on a line it matches | a `RegexSet`, then one regex | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/set | 2,391 | 2.5x | 2.4x | 0.9x to 6.0x | 2.4x | 2.4x | 1.4x to 5.5x |
| Run a stock grok pattern (`^%{NAME}$`), on a line it doesn't | the regex crate's captures | access_anchored.grippo.late_miss vs access_anchored.regex_reuse.late_miss | 4,000 | 17.7x | 2.1x | 1.9x to 17.7x | 5.7x | 1.8x | 1.8x to 5.7x |
| Run a list of grok patterns, on a line it matches | one regex a pattern | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/regex | 2,391 | 1.9x | 1.9x | 0.8x to 4.7x | 2.1x | 2.2x | 1.3x to 4.7x |
| Run a grok pattern, on a line it doesn't | the regex crate's captures | firewall.grippo.late_miss vs firewall.regex_reuse.late_miss | 3,536 | 6.2x | 1.9x | 1.0x to 15.6x | 4.1x | 1.4x | 1.0x to 4.7x |
| Read a user agent | ua-parser | grippo/user_agent vs ua_parser/user_agent | 14,366 | 1.7x | 1.7x | 1.2x to 1.7x | 1.7x | 1.6x | 1.0x to 1.7x |
| Read CSV | the csv crate | grippo-stream@campaign-ips vs csv-stream@campaign-ips | 3,789 | 2.2x | 1.6x | 1.1x to 2.2x | 2.2x | 1.7x | 1.2x to 2.2x |
| Run a list of grok patterns, on a line it doesn't | a `RegexSet`, then one regex | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/set | 3,318 | 1.6x | 1.5x | 1.4x to 1.6x | 1.7x | 1.7x | 1.6x to 2.2x |
| Find any of a word list | aho-corasick | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/ac-lf | 2,558 of 3,165 | 2.5x | 1.4x | 0.9x to 2.5x | 1.7x | 1.4x | 1.1x to 2.1x |
| Split a stream into records | a hand-written memchr loop | lf@syslog-each-chunk vs lf@syslog-memchr-chunk | 18,996 | 1.4x | 1.2x | 1.1x to 1.4x | 1.4x | 1.1x | 0.7x to 1.4x |
| Filter JSON records with a CEL expression | hand-written sonic-rs reads | sessions@flypaper/lowered vs sessions@flypaper/hand | 3 of 2,737 | 1.2x | 1.1x | 0.9x to 1.2x | 1.1x | 0.9x | 0.8x to 1.1x |
| Find any of a word list | a regex alternation | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/regex | 2,558 of 3,165 | 2.0x | 1.0x | 1.0x to 2.0x | 2.0x | 1.0x | 0.5x to 2.0x |
| Match a regex | the regex crate | regex/logfmt-general/firewall/grippo vs regex/logfmt-general/firewall/regex | 7,556 of 14,684 | 1.0x | 1.0x | 0.8x to 1.0x | 1.0x | 1.0x | 0.8x to 1.0x |

</details>

A figure over 1x means grippo takes less, and one under 1x is a loss. Where an alternative can be written several ways, each figure is held to the way that takes least of it. A row that runs in chunks of 320 records leaves out the few after the last whole chunk. See every case, losses included, in [how-fast.tsv](data/how-fast.tsv).

### The logs

| Log | Source | Licence | What we read |
| --- | --- | --- | --- |
| Syslog, mail and login, web access, iptables | [Honeynet Scan of the Month 34](http://log-sharing.dreamhosters.com/) | "public; use for whatever you want" | a Linux honeypot in 2005 |
| Syslog, login, web access | [Zenodo 20001206](https://zenodo.org/records/20001206) | MIT | servers of two public bodies in Indonesia |
| Login | [SecRepo](https://www.secrepo.com/) | CC-BY-4.0 | one server's `auth.log` |
| Web access | [Zenodo 18895701](https://zenodo.org/records/18895701) | CC-BY-4.0 | an online shop |
| Web access | [NASA's web log, July 1995](https://ita.ee.lbl.gov/html/contrib/NASA-HTTP.html) | freely redistributed | the lines a combined log rule doesn't match |
| FortiGate traffic, Suricata events | [Splunk BOTS v1](https://github.com/splunk/botsv1) | CC0 | a security exercise's network |
| Cisco ASA | [Splunk BOTS v3](https://github.com/splunk/botsv3) | CC0 | the same, two years on |
| User agents | [uap-core](https://github.com/ua-parser/uap-core) | Apache-2.0 | browser strings its contributors collected |
| Honeypot sessions (JSON) and campaigns (CSV) | [flypaper](https://github.com/zer0contextlost/flypaper) | CC-BY-4.0 | an SSH and web honeypot in 2026 |

We take up to 4,000 lines of each log file, repeats included, spread evenly over what we download. That is the first part of each BOTS file, the first 20,000 requests of NASA's log and the whole of the rest. The user agents are uap-core's whole lists, each string once. [The manifest](../crates/grippo-bench/benches/instr/fixtures/manifest.toml) pins each download by its sha256. The online shop's log is out of the grok row, because its client addresses were swapped for names such as `IP_000001`, which no grok address matches.

The regexes come from [logalize](https://github.com/deponian/logalize) (MIT), the word lists from logalize and the [OWASP CRS](https://github.com/coreruleset/coreruleset) (Apache-2.0), and the sshd patterns from the [CrowdSec hub](https://github.com/crowdsecurity/hub) (MIT). We ran all 15 of logalize's regexes, each on the logs it matches a line of, and all four of its word lists, two of CRS's file-name lists and all 16 sshd patterns. None was chosen by its speed.

## Grok

Most stock formats in their anchored spelling (`^%{NAME}$`), alone in a parser, run as compiled code, so they save more than the same pattern unanchored. A line the pattern doesn't match is counted apart from one it does, because the two save very different amounts. In the middle case grippo saves most against the regex crate on a match and against the grok crate on a miss.

Compiled stock formats beat a DFA in front of PCRE2-JIT on a hit. PCRE2-JIT run alone beats them on a hit, and on a late miss for the firewall deny line. See [the PCRE2-JIT comparison](benchmarks.md#compiled-stock-formats-against-pcre2-jit).

A profile-guided build trained on your own lines takes more off a grok line, most on the step interpreter. See [how profile-guided builds work](build-optimisation.md#profile-guided-builds-and-bolt).

## Word lists

grippo reorders the words of a set of 64 after 32 KiB of searching and again after 1 MiB, so reuse a set across searches and later ones take fewer instructions. A smaller set waits longer and one of eight words or fewer keeps your order ([a literal set in any order](benchmarks.md#a-literal-set-in-any-order)).

### Building on demand

grippo delays building its faster engine on a short search, and a long input can justify building it early, so a one-off job usually skips the build. The [cold-job rows and what each build costs](benchmarks.md#building-on-demand) are in benchmarks.md.

## JSON

`json::Paths` reads a few named fields without building a value tree ([JSON fields from small records](benchmarks.md#json-fields-from-small-records)). Writing parsed fields as JSON builds no tree where the fields of one object sit together, which is what it saves over a serde_json `Value` built by hand. A line cut short is most often rejected after one scan of its brackets, which costs far less than a failed parse.

## XML

`xml::Paths` takes selected fields from an XML document and skips the subtrees outside the paths it was asked for. The full `xml` parser checks UTF-8, matching tags and references and writes every field. See [XML readers compared](benchmarks.md#xml-readers-compared).

## CEL filters

A filter on a CEL expression tests the fields it names in the record's own bytes. The cel crate's interpreter needs each of them as a cel value first. The table's cases are one three-term filter over Suricata events and one over honeypot sessions. A `ProgramSet` of 986 rules is counted against hand-written reads and `HashMap` lookups on test records. More in [CEL filters](benchmarks.md#cel-filters).

## The driver and format detection

Name the parsers in `ParsePlan` when you know the input formats. `auto` checks each line's signature and `auto*` also examines every value a parser writes, so keep `auto*` for nesting you don't know. The detector tests the start of a line against the anchored markers first, so a line nothing claims is cheap to reject. See [the driver](benchmarks.md#the-driver).

## Timestamps

Web, syslog and other times read by a format string save the most. jiff takes fewer instructions on an epoch that is already a number. See [timestamps against the crates](benchmarks.md#timestamps-against-the-crates).

## Formats

The CSV row is two long files, each through one reader on each side. INI, TOML, MessagePack and protobuf run on the crates they wrap, so they stay about level with them. The key=value parser takes multi-byte delimiters (`a::1 | b::2`), and the syslog reader's Cisco forms are off by default because they cost extra instructions when switched on. See [formats over the crates they wrap](benchmarks.md#formats-over-the-crates-they-wrap).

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

See the [driver's counters](parse-reference.md#counters) and the [matcher's](strmatch.md).

## Where alternatives win

CPU is instructions. The first seven are on [real logs](#the-logs). See the counts [case by case](benchmarks.md#where-alternatives-win-case-by-case).

| Job | How much | Use instead |
| --- | --- | --- |
| Filter Suricata events with a CEL expression | 1.1x the time, 1.2x the CPU | sonic-rs reads that stop at the first false term. Reading every field in one `get_many` takes 1.4x grippo's time |
| Split lines, one record a call | 1.4x the CPU, 1.1x less time | a `memchr` loop, or grippo in chunks, which is 1.4x faster than the loop |
| Run a regex that has no typed plan | up to 1.2x the time and the CPU | the regex crate |
| Look for web file names from a word list | up to 2.1x the CPU, about the same time | the regex crate |
| Look for a word list that few lines hold | up to 1.1x the time, less CPU | aho-corasick, its match kind set to leftmost-first |
| Run the Cisco deny rule unanchored, on a line it matches | 1.05x the time, 1.8x less CPU | the grok crate, or cut the `%ASA-n-nnnnnn: ` tag and use `^%{CISCOFW106023}$`, which is 5.7x faster than it |
| Run 16 sshd patterns, one server's log of three | 1.3x the time, 1.3x less CPU | a regex a pattern, or a `RegexSet` first at 1.1x |
| Split NDJSON, counted frames or MessagePack, one record a call | 1.4x to 1.8x the CPU | a hand-written loop, or grippo in chunks |
| Split lines on arm64 | 1.2x the CPU | a `memchr` loop |
| Split a JSON text sequence | up to 8x the CPU | a `memchr` split, if you don't need where each value ends |
| Read CSV records of about 9 bytes | up to 1.1x the cycles | the csv crate |
| Write a record as JSON | up to 1.9x the CPU | serde_json or sonic-rs, if you already hold a tree |
| Read NDJSON and write it again | 1.1x to 1.8x the CPU | sonic-rs |
| Rule out one kind of key in a JSON record of 185 keys | 7.6x the CPU | two `memmem` passes, then read the keys where they hit |
| Read an epoch that is already a number | up to 1.3x the time and 1.1x the CPU | jiff |
| Pick from 986 CEL rules when the first field settles it | up to 1.3x the CPU | `HashMap` lookups |
| Build those rules and ask once | 4.1x the CPU | `HashMap`s |
| Build the bundled scrubber for one line | 9.5x the CPU of a keyword filter with fewer checks | keep one scrubber |
| [Build a list of three grok patterns](benchmarks.md#building-a-grok-list-once) for one line | 1.6x the CPU | the regex crate, or keep the list |
| Build a `StrMatcherSet` | up to 2x the CPU | one joined regex or a regex a pattern, or keep the set |
| Read 64 lines that aren't UTF-8 with a new grok parser | 1.3x the CPU | the regex crate |
| Python: read one ISO 8601 time | 1.9x the time | `datetime.fromisoformat`, or grippo on a batch |
| Python: split a stream | 1.2x to 1.7x the time | `readlines` |
| Python: parse a batch of CSV lines | 1.2x the time | one `csv.reader` over all of them |
| Python: filter a dict with a CEL expression | 1.4x to 1.5x the time | a Python condition |
| Python: find a clock time near the start of a syslog line | 1.1x the time | `re` |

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

Every figure under [How fast](#how-fast) comes from `scripts/how_fast.py` on one pinned core of one host. See the revision each row ran on in [how-fast.tsv](data/how-fast.tsv). Both arms run in turn at the same number of iterations, and one run gives both the elapsed time and the user instructions (`instructions:u`). Each repeat gives a ratio and a figure is the median of 7. Each rival is built once and reuses its buffers where its API allows, unless building it is the job. Both arms are held to the same answers, by an assertion over the lines or a sum over the run, and a pair that differs isn't counted. The run fails at its end if one pair wasn't counted.

The build is the [tuned build](build-optimisation.md) (release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ) without PGO or BOLT. The regex crate runs on its default features, and fancy-regex shares grippo's build of regex-automata, its full DFA included. The arm64 row under [where alternatives win](#where-alternatives-win) was counted with `/usr/bin/time -l`. grippo is a library so your binary's build decides how fast it runs.

Between two builds of grippo we compare instructions, because a count repeats from run to run where elapsed time moves with the CPU. See [the job-by-job table](benchmarks.md#against-what-youd-otherwise-use-job-by-job) for elapsed times, other builds, the revision and date of the run, the history of each result and the commands to rerun them.

## The harness

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work and setup stayed out of the count. Each row records how noisy the CPU was.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

See the [release comparison](success-table.md) for how this release moved against the last.
