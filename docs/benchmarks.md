# Benchmarks

<!-- doc-age: history -->

Every bench row grippo has, how each was run, and the decision it drove. This is the deep end. [performance.md](performance.md) has the short version, and the README the headline.

A row cites its kind, as the suite's bench standard names them: a W bench (Gungraun, `instructions:u` an operation), a micro bench (an `instr_*` example, `instructions:u` by slope) or Criterion (ns). Rows of different kinds, tools or builds aren't read against each other. Each section dates its run and names its build: default release, tuned (the CPU flags and fat LTO in [build-optimisation.md](build-optimisation.md)), or tuned with PGO and BOLT. Criterion times are medians, so treat them as 2x bands. There's no arm64 bench host, so there's no arm64 column.

In-repo builds use cel 0.16.1 with the parser API of one commit from our fork (`[patch.crates-io]` in the workspace [`Cargo.toml`](../Cargo.toml)), which adds the Pratt parser and doesn't change evaluation. Every figure here for what cel answers or how fast it runs is that build's.

<details>
<summary>Contents</summary>

- [The grind tools](#the-grind-tools)
- [Which bench drove which decision](#which-bench-drove-which-decision)
- [Gates](#gates)
- [Against what you'd otherwise use, job by job](#against-what-youd-otherwise-use-job-by-job)
- [Techniques](#techniques)
- [What lost on a bench](#what-lost-on-a-bench)
- [What a primitive costs](#what-a-primitive-costs)
- [Grok against PCRE2-JIT](#grok-against-pcre2-jit)
- [Against the regex and grok crates](#against-the-regex-and-grok-crates)
- [Public patterns on real logs](#public-patterns-on-real-logs)
- [A format as a spec against hand-written code](#a-format-as-a-spec-against-hand-written-code)
- [What a grok parser costs, before you run it](#what-a-grok-parser-costs-before-you-run-it)
- [How close the price gets](#how-close-the-price-gets)
- [How much of a rule corpus runs on native steps](#how-much-of-a-rule-corpus-runs-on-native-steps)
- [Long grok lists](#long-grok-lists)
- [Compiled at build time](#compiled-at-build-time)
- [The stock formats, compiled](#the-stock-formats-compiled)
- [Compiled stock formats against PCRE2-JIT](#compiled-stock-formats-against-pcre2-jit)
- [Quoted strings](#quoted-strings)
- [A run of a character class](#a-run-of-a-character-class)
- [Java's `$` and the field validators](#javas--and-the-field-validators)
- [Profile-guided builds](#profile-guided-builds)
- [JSON: why sonic-rs lost, and why it shouldn't have](#json-why-sonic-rs-lost-and-why-it-shouldnt-have)
- [JSON, read once](#json-read-once)
- [A record cut short](#a-record-cut-short)
- [JSON fields from small records](#json-fields-from-small-records)
- [JSON fields below the top level](#json-fields-below-the-top-level)
- [JSON keys against a prefilter](#json-keys-against-a-prefilter)
- [XML, read once](#xml-read-once)
- [Three paths from an XML document](#three-paths-from-an-xml-document)
- [CEL filters](#cel-filters)
- [First match and one `==`, in instructions](#first-match-and-one--in-instructions)
- [The CEL fallback](#the-cel-fallback)
- [A set with several regexes](#a-set-with-several-regexes)
- [A literal set in any order](#a-literal-set-in-any-order)
- [A dense literal set](#a-dense-literal-set)
- [Building on demand](#building-on-demand)
- [The driver](#the-driver)
- [Detecting a format](#detecting-a-format)
- [Framing JSON](#framing-json)
- [Stream splits against hand-written code](#stream-splits-against-hand-written-code)
- [key=value delimiters of several bytes](#keyvalue-delimiters-of-several-bytes)
- [CSV and logfmt against what a developer would write](#csv-and-logfmt-against-what-a-developer-would-write)
- [Formats over the crates they wrap](#formats-over-the-crates-they-wrap)
- [User agents](#user-agents)
- [Against ripgrep](#against-ripgrep)
- [Scrubbing a line](#scrubbing-a-line)
- [Whole workloads, in instructions](#whole-workloads-in-instructions)
- [W1, a loader](#w1-a-loader)
- [W2, a transform](#w2-a-transform)
- [W3, a receiver](#w3-a-receiver)
- [W4, an agent](#w4-an-agent)
- [W5, hostile records](#w5-hostile-records)
- [Checking a record whole](#checking-a-record-whole)
- [Elapsed time on a quiet host](#elapsed-time-on-a-quiet-host)
- [Why a count moves between runs](#why-a-count-moves-between-runs)
- [Threads and async on a tokio worker](#threads-and-async-on-a-tokio-worker)
- [When to count cycles](#when-to-count-cycles)
- [The scrub hot path](#the-scrub-hot-path)
- [Baselines for the foundation placements](#baselines-for-the-foundation-placements)
- [Baselines: W1 and W2](#baselines-w1-and-w2)
- [Baselines: W3, W4 and W5](#baselines-w3-w4-and-w5)
- [Baselines: the scrub hot path](#baselines-the-scrub-hot-path)
- [W6, binary records](#w6-binary-records)
- [W7, the arms the placements add: filters](#w7-the-arms-the-placements-add-filters)
- [W7, the arms the placements add: sizes](#w7-the-arms-the-placements-add-sizes)
- [Timestamps against the crates](#timestamps-against-the-crates)
- [Where alternatives win, case by case](#where-alternatives-win-case-by-case)
- [Metrics](#metrics)

</details>

## The grind tools

Every grind round does the same few jobs, so each one is a script. They run where you start them. Put `hyperi-ai remote run [--bench] --` in front to send one to a build or bench host. A count from these scripts steers a grind, and a baseline or a pull request row comes from `hyperi-ci bench table`.

| Tool | What it answers | Command |
| --- | --- | --- |
| `scripts/gate.sh` | Is the branch fit to push? Every tracked lockfile resolves, fmt, clippy on x86_64, aarch64 Linux, aarch64 darwin (lib and bins, on the features that build no C) and the wasm32 library, the bench crates on the other targets and across their features, then `hyperi-ci check` with its whole log kept in `target/gate`. | `hyperi-ai remote run -- scripts/gate.sh` |
| `scripts/w_ab.py ab` | Did a change move a W row? The bench at a base revision against the working tree, in 3 ABBA blocks with each run saved as a Gungraun baseline. A row gives the median and range of the six pair changes, the noise floor and the bench standard's regression and win verdicts. | `hyperi-ai remote run --bench -- scripts/w_ab.py ab --base SHA --filter 'instr::app::receiver::*'` |
| `scripts/w_ab.py callgrind` | Where does an arm's cost sit, and where did it move? Self cost by function and line an operation, base against working tree. Callgrind's counts never go beside perf's. | `hyperi-ai remote run -- scripts/w_ab.py callgrind --base SHA --filter 'instr::app::receiver::frame'` |
| `scripts/bench_optimised.py` | The same A/B for the `instr_*` examples, which aren't Gungraun benches yet: instructions an iteration by slope, base against working tree. `--callgrind` counts under Callgrind in place of perf, for a host with no counters. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_scrub --instructions --features scrub-json,record,parse --base SHA --pin 0` |
| `scripts/speed_gate.py` | May a step of a release land? Wrong answers and lost rows fail first, then each row's instructions and allocations are held to the step before and the last release. They're counted in parallel, a process a CPU on all but two. `--cpu-time` counts one arm at a time, so CPU time can be compared. `scripts/alloc_count.c`, preloaded, counts the allocations. `--quick` leaves the W rows out, takes the other benches whose features the changed files touch and names the parts it left as the last step counted them. A full step into the same directory counts those, and the release page rejects a run that still holds one. Every run is counted from one directory, since the length of a path moves a count. A stopped run goes on at the next arm. A part that didn't run fails, and so does a row whose baseline has no figure. | `hyperi-ai remote run -- python3 scripts/speed_gate.py step ~/gate/STEP --last ~/gate/BEFORE --release ~/gate/RELEASE` |
| `scripts/success_table.py` | What did a release change? It joins the runs `speed_gate.py take` kept of two releases into `docs/data/release-speed.tsv` and writes [the release page](success-table.md): which rows take fewer or more instructions, and each row an alternative wins. The earlier release is counted with `take v0.5.10 ~/gate/v0.5.10 --inputs .`, its library on this tree's bench code and corpus, so every row reads the same input on both sides. A row the earlier library can't run has no figure, and the page says how many. It stops when the runs came from another host, compiler, bench code or corpus. | `python3 scripts/success_table.py ~/gate/v0.5.10 ~/gate/v0.5.11` |
| `scripts/how_fast.py` | grippo against each alternative a developer would use, a row for each. | `--build DIR` on a build host, `DIR` copied to the bench host if that's another one, then `hyperi-ai remote run --bench -- python3 scripts/how_fast.py --exes DIR --revision SHA > how-fast.log`, its lines that start `TSV` saved without that prefix as `docs/data/how-fast.tsv`. `--docs` then writes every published table and chart from that file and `grippo-py/benches/how-fast.tsv` |
| `scripts/bench_rows.py` | Does a run still give every row? `docs/data/bench-rows.tsv` lists each row of `speed_gate.py` and both `how_fast.py` harnesses with its features, inputs and their sha256, the figures it must fill and, for a Python row, the digest of its answers. A missing row or figure, an unlisted row, or a moved input or answer fails, and so does a page that shows another run's figures. | `scripts/bench_rows.py check docs/data/how-fast.tsv grippo-py/benches/how-fast.tsv` in the tree measured. After a deliberate bench change, `hyperi-ai remote run -- python3 scripts/bench_rows.py freeze --how-fast HOW_FAST.tsv --py PY.tsv > target/rows.tsv && mv target/rows.tsv docs/data/bench-rows.tsv`. For new arms of a `table` bench alone, `freeze --only BENCH` keeps every other row |
| `instr_cel_time` | How many instructions a record costs through CEL timestamp and duration filters on the cel fallback, beside other fallback filters and [filters that compile to native checks](#cel-filters), which the timestamp work must leave alone. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_cel_time --instructions --features expr-cel` |
| `instr_extend` | What a [field](grok-reference.md#your-own-fields) or a [CEL function](cel-fallback.md#your-own-functions) of your own costs, each beside grippo's own part doing the same job. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_extend --instructions --features grok,expr-cel` |
| `instr_int` | What `int(v) > 5` costs over 64 records at each of 11 lengths of `v` from 1 to 18 digits, with a string compare on 4-digit records as the floor. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_int --instructions --features expr` |
| `instr_line_end_d` | What three `$` patterns cost on 27 test strings, read as Java and as PCRE, each beside its fancy-regex spellings. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_line_end_d --instructions --features backtracking` |
| `instr_other_text` | What a call costs on text its pattern or format isn't written for: a lookahead and a backreference on a novel's chapters, a grok list on JSON, JSON read as `.properties` and as an S3 log line, and CSV read as `key=value` pairs. `s3-line` is an S3 log line read as one. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_other_text --instructions --features backtracking,grok,format-cloud,format-ini,format-kv` |
| `instr_pairs` | What reading a line's `key=value` pairs costs for syslog structured data, query strings and a FortiGate line, each beside the loop a developer writes. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_pairs --instructions --features format-kv,format-query,format-syslog,grok` |
| `instr_strmatch_set` | What a `StrMatcherSet` of words and regexes costs a web access log line at 2 to 1,004 patterns, beside one joined regex, `RegexSet` and a regex a pattern. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_strmatch_set --instructions --features strmatch` |
| `instr_tokio` | What W3's parse and scrub steps cost bare and through `grippo::tokio::sized`, where a sized arm should stay within 2% of its bare arm. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_tokio --instructions --features tokio,scrub,format-syslog` |
| `instr_xml_reads` | What ten Sysmon paths of an XML record cost read in one `find_all` against a `find` each, and a [stage](reads.md)'s reads on demand. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_xml_reads --instructions --features xml,record` |
| `instr_xml_repeats` | What writing repeated XML elements from `Fields` costs with and without the repeats renamed out, beside the copy a developer makes as a `Vec` of cloned pairs. | `hyperi-ai remote run --bench -- scripts/bench_optimised.py instr_xml_repeats --instructions --features format-xml,record` |

`--base` takes a SHA, never a remote branch name, because a build host has no such ref. `w_ab.py` builds both sides in one worktree path, as a build in another directory moves a count. Without `--base` the `callgrind` verb reads the working tree alone.

## Which bench drove which decision

| Decision in grippo | The row that decided it | Code | Section |
| --- | --- | --- | --- |
| A grok parser tries its steps before the DFA | A timestamp-level-message hit 397 to 178 ns, under PCRE2-JIT's 306 | `grok/grok/plan.rs` | [Grok against PCRE2-JIT](#grok-against-pcre2-jit) |
| The first try runs on a budget and turns itself off after a run of misses | Unbounded, a miss among hits cost 27 times the miss alone | `grok/grok/plan.rs` | [Grok against PCRE2-JIT](#grok-against-pcre2-jit) |
| Grok patterns compile to Rust at build time | CRI on the step plan 14.5x a hand parser, 70% of a compiled line in one timestamp end | `grippo-macros/src/codegen.rs` | [A format as a spec](#a-format-as-a-spec-against-hand-written-code), [Compiled at build time](#compiled-at-build-time) |
| Each compiled branch stays a function | Branches inlined as blocks: about 10% slower | `grippo-macros/src/codegen.rs` | [The stock formats, compiled](#the-stock-formats-compiled) |
| A grok list sizes its DFA cache and NFA limit by its length, and takes captures from each pattern's own regex | 100 patterns 56,948 to 66 ns a line, 2,418 patterns stopped asking for 316 GB | `grok/grok/parser.rs` | [Long grok lists](#long-grok-lists) |
| `Parser::cost` prices a pattern from its steps | Priced within 0.79 to 1.00 of measured on four patterns | `grok/grok/plan.rs` | [What a grok parser costs](#what-a-grok-parser-costs-before-you-run-it) |
| A class run reads a table under 16 bytes and vector steps from 16 | 1 KB `NOTSPACE` 664 to 33 ns, a 4-byte table prefix gave the gain back | `kernel/kernel.rs` | [A run of a character class](#a-run-of-a-character-class) |
| The quoted string asks `memchr2` for the next quote or backslash | Access log at 1 KB 738 to 373 ns | `field/` | [Quoted strings](#quoted-strings) |
| NDJSON is read once, with no value tree | 300 real lines 1,069 to 268.5 us a pass | `formats/format/ndjson/walk.rs` | [JSON, read once](#json-read-once) |
| A JSON record that can't close is `Incomplete` before the walk | 256 B cut lines 13,415 to 458 instructions | `json/json/` | [A record cut short](#a-record-cut-short) |
| `xml::Paths` is built on a scanner of our own | The memchr scanner 2.2 to 2.6 times quick-xml | `xml/xml/` | [XML readers compared](#xml-readers-compared) |
| CEL filters lower to native checks | 24 times as fast as cel's interpreter on a wide test record and up to 3.7 times on real events | `expr/expr/` | [CEL filters](#cel-filters) |
| A literal set plans its Teddy order after 32 KiB | 64-word miss 74,955-93,112 to 19,262 in every order | `strmatch/strmatch/scan.rs` | [A literal set in any order](#a-literal-set-in-any-order) |
| A dense literal set walks aho-corasick's DFA | 32 words, hit 164,974 to 79,851 | `strmatch/strmatch/scan.rs` | [A dense literal set](#a-dense-literal-set) |
| A set of several regexes holds one engine over the patterns it can join | `is_match` on 100 patterns, miss 15,671 to 3,025 instructions | `strmatch/strmatch/joined.rs` | [A set with several regexes](#a-set-with-several-regexes) |
| The detector tests anchored markers first | A 1 KB line nothing claims 1,611 to 95.7 ns | the detector | [Detecting a format](#detecting-a-format) |
| The detector's prefilter stays on | Off, the mixed stream went 926 to 1,081 ns | the detector | [Detecting a format](#detecting-a-format) |
| JSON splits read 64 bytes a step | `json_concat` 9,229 to 2,840 instructions | `framing/` | [Framing JSON](#framing-json) |
| Every stream split runs one loop with a kernel a split | MessagePack 992 to 818 instructions a record | `framing/io/scan.rs` | [Stream splits](#stream-splits-against-hand-written-code) |
| One-byte key=value delimiters get a scan of their own | Multi-byte checks cost 1.3 to 1.7 times, the scan took misses 28-31% under the start | `formats/format/kv.rs` | [key=value delimiters](#keyvalue-delimiters-of-several-bytes) |
| CSV quotes header names once a stream | 5.1 times under the csv crate | `parser/parse/columns.rs` | [CSV and logfmt](#csv-and-logfmt-against-what-a-developer-would-write) |
| TOML, MessagePack and protobuf share one walker passing names down | MessagePack and protobuf under the crates they wrap | `formats/format/tree.rs` | [Formats over the crates](#formats-over-the-crates-they-wrap) |
| The scrubber runs only the PII checks a line has a candidate for | A clean 256 B line 5.91 to 3.41 us | `scrub/` | [Scrubbing a line](#scrubbing-a-line) |
| The generic secret rules get an 8 MiB DFA cache and search from their keywords | Real lines, secret rules 5.62 to 2.86 us | `scrub/` | [Real lines](#real-lines) |
| Instruction A/Bs pin glibc's malloc cache at 4096 | `parse` ranged 2.4% between runs, 0.000% with the cache off | the `instr` bench config | [Why a count moves](#why-a-count-moves-between-runs) |
| Gate on instructions, never on time across builds | `fields-clone` moved -2.1% to +6.7% in time across identical builds | `scripts/bench_optimised.py` | [The scrub hot path](#the-scrub-hot-path) |
| A time layout a kernel reads goes to that kernel | clf strptime 1,330 to 379 instructions | `field/time/kernel.rs` | [Timestamps against the crates](#timestamps-against-the-crates) |

To run them:

```sh
cargo bench --bench grok --features grok       # grok: native steps against the regex
cargo bench --bench strmatch --features strmatch     # string matching tiers
cargo bench --bench costs --all-features             # every primitive, fixed plus per byte
cargo bench --bench vs_crates --features grok --no-run  # grippo against the regex and grok crates, read by scripts/bench_vs_crates.py
```

With `CRITERION_HOME` and `GRIPPO_COSTS_OUT` set, the costs bench ends by writing the table `grippo::cost` reads:

```sh
env CRITERION_HOME=crit GRIPPO_COSTS_OUT=crates/grippo/src/sub/core/cost/x86_64.tsv cargo bench --bench costs --all-features
```

To compare grippo against your own code, put both in one bench binary and alternate them. Identical source compiled into two builds has moved up to 11.5% in instructions per call on a small function, and up to 13% in time, so two binaries can't settle a gap under about 12%. Count `instructions:u` with `perf stat` over two run lengths and take the slope, so start-up drops out.

## Gates

A change has to clear these before it lands.

- grippo has to be at least as fast as what you'd otherwise use, on every job. A row where the alternative wins is a grippo problem to fix.
- An always-on change adds at most 2% instructions on W1 and W5.
- A default-on change needs 5% fewer instructions on two of W2 to W4.

Under 2% slower, it ships. From 2% to 5%, it has to pay for itself. Over 5%, rework it or make it opt-in.

`scripts/speed_gate.py` holds every row to the step before and the last release. Over 2% more instructions, allocations or bytes allocated is reported and 5% fails, or past the limit [speed-exceptions.tsv](data/speed-exceptions.tsv) gives that figure of the row with its reason. It doesn't test the rules for the W rows or for an alternative, which a pull request answers. A row taken out on purpose is listed there as `gone`. A first allocation fails, and the W rows have no allocation figure. A bench whose own files changed since the earlier run, its input included, is named under the verdict. Another engine's arm is reported and never fails, because with no grippo code in it only the code around it can move it. A `-first` arm is one call in a fresh process. Hash seeds move some rows by several percent between processes, so a row over a line is counted seven times a side, judged on the medians and shown with the range of its counts. The earlier side of a bench whose own files changed keeps its one count. CPU time is compared only between runs taken with `--cpu-time`, reported above 15% and never failing, because a shared host's timings vary. It's read where the core clock moved 5% or less.

## Against what you'd otherwise use, job by job

`scripts/how_fast.py` runs each job on grippo and on what a developer would otherwise write or pull in. A case is one rule, format or input run both ways, and it counts when both return the same result. aho-corasick's default match kind may end a word in another place and still counts. The two arms take turns at one N, and each of 7 repeats gives one ratio of the other code's cost over grippo's, in elapsed time and in `instructions:u`. A ratio over 1 means grippo takes less.

The top case is the one with the highest ratio in elapsed time among those with at least 2,000 lines, or among all of them where none has that many. A grok rule's repeats count once. Its instructions are the same case's. The middle and the range are over every case. Where an alternative can be written several ways, each figure is held to the way that takes least of it. A grok line that matches and one that doesn't are separate jobs.

A job marked `test input` runs on records we wrote or picked, so it backs no claim outside this page. The rest run on [real logs](performance.md#the-logs), the grok ones on up to 4,000 lines a file with their repeats.

Counted on a bench host (an Intel Core i7-1255U, one core pinned), release build with fat LTO, `x86-64-v3` and PCLMULQDQ, no PGO or BOLT. [how-fast.tsv](data/how-fast.tsv) has every pair with its revision, its iterations and the lowest and highest of its repeats. The regex crate runs on its default features. fancy-regex shares grippo's build of regex-automata, its full DFA included. [Where alternatives win](performance.md#where-alternatives-win) has the jobs where an alternative takes less.

| Job | What you'd use | Top case | Its lines | Time | Middle | Range | Instructions | Middle | Range | Cases | Lowest case |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Match a regex | regex 1.13.2 | regex/logfmt-general/firewall/grippo vs regex/logfmt-general/firewall/regex | 7,556 of 14,684 | 1.0x | 1.0x | 0.8x to 1.0x | 1.0x | 1.0x | 0.8x to 1.0x | 106 | regex/path/access@zenodo-20001206-y/grippo vs regex/path/access@zenodo-20001206-y/regex |
| Find any of a word list | regex 1.13.2 | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/regex | 2,558 of 3,165 | 2.0x | 1.0x | 1.0x to 2.0x | 2.0x | 1.0x | 0.5x to 2.0x | 25 | words/lfi-os-files/access@zenodo-20001206-x/grippo vs words/lfi-os-files/access@zenodo-20001206-x/regex |
| Find any of a word list | aho-corasick 1.1.5, default match kind | words/info/syslog@sotm34/grippo vs words/info/syslog@sotm34/ac | 28 of 3,925 | 7.9x | 3.1x | 1.5x to 7.9x | 5.0x | 2.1x | 1.5x to 5.1x | 25 | words/restricted-files/access@zenodo-20001206-y/grippo vs words/restricted-files/access@zenodo-20001206-y/ac |
| Find any of a word list | aho-corasick 1.1.5, leftmost-first | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/ac-lf | 2,558 of 3,165 | 2.5x | 1.4x | 0.9x to 2.5x | 2.7x | 1.4x | 1.1x to 2.7x | 25 | words/warning/syslog/grippo vs words/warning/syslog/ac-lf |
| Run a grok pattern list, on a line it matches | regex 1.13.2 engine, one regex a pattern, captures reused | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/regex | 2,391 | 1.9x | 1.9x | 0.8x to 4.7x | 2.1x | 2.2x | 1.3x to 4.7x | 4 | sshd/hit@secrepo/grippo vs sshd/hit@secrepo/regex |
| Run a grok pattern list, on a line it matches | regex 1.13.2 RegexSet, then the captures of the first pattern it gives | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/set | 2,391 | 2.5x | 2.4x | 0.9x to 6.0x | 2.4x | 2.4x | 1.4x to 5.5x | 4 | sshd/hit@secrepo/grippo vs sshd/hit@secrepo/set |
| Run a grok pattern list, on a line it doesn't | regex 1.13.2 engine, one regex a pattern, captures reused | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/regex | 3,318 | 10.1x | 8.4x | 3.8x to 13.9x | 11.7x | 10.4x | 7.2x to 14.9x | 5 | sshd/miss@zenodo-20001206-y/grippo vs sshd/miss@zenodo-20001206-y/regex |
| Run a grok pattern list, on a line it doesn't | regex 1.13.2 RegexSet, then the captures of the first pattern it gives | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/set | 3,318 | 1.6x | 1.5x | 1.4x to 1.6x | 1.7x | 1.7x | 1.6x to 2.2x | 5 | sshd/miss@zenodo-20001206-y/grippo vs sshd/miss@zenodo-20001206-y/set |
| Parse a timestamp, test input | jiff 1.1.1 | ymd_hms_utc/grippo-java vs ymd_hms_utc/jiff-1.1.1-strtime | | 5.0x | 1.9x | 1.0x to 5.0x | 5.0x | 2.2x | 0.9x to 5.7x | 14 | epoch_float/grippo-parse_value vs epoch_float/jiff-1.1.1-epoch |
| Parse a timestamp, test input | chrono 0.4.46 | clf/grippo-clf vs clf/chrono-0.4.46-items | | 7.5x | 3.7x | 1.0x to 7.5x | 6.6x | 3.0x | 1.3x to 6.6x | 14 | zone_ignored/grippo-iso-grok vs zone_ignored/chrono-0.4.46-rfc3339+chrono-tz-0.10.4 |
| Parse a timestamp, test input | time 0.3.55 | clf/grippo-clf vs clf/time-0.3.55-description | | 7.0x | 3.8x | 1.2x to 7.0x | 6.7x | 2.6x | 1.3x to 6.7x | 10 | iso_offset/grippo-iso-grok vs iso_offset/time-0.3.55-rfc3339 |
| Parse a timestamp, test input | speedate 0.19.0 | epoch_float/grippo-parse_value vs epoch_float/speedate-0.19.0 | | 5.8x | 2.8x | 1.4x to 5.8x | 3.8x | 2.4x | 1.4x to 4.6x | 8 | splunk_n/grippo-percent-n vs splunk_n/speedate-0.19.0 |
| Parse a timestamp, test input | httpdate 1.0.4 | http_date/grippo-rfc2822 vs http_date/httpdate-1.0.4 | | 2.6x | 2.6x | | 2.5x | 2.5x | | 1 | http_date/grippo-rfc2822 vs http_date/httpdate-1.0.4 |
| Parse a timestamp | jiff 1.1.1 | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/jiff-1.1.1-strtime | 3,165 | 5.0x | 4.2x | 1.7x to 5.0x | 4.5x | 4.5x | 1.8x to 5.7x | 14 | iso_z@zenodo-20001206-y/grippo-iso-grok vs iso_z@zenodo-20001206-y/jiff-1.1.1-timestamp |
| Parse a timestamp | chrono 0.4.46 | syslog_noyear@zenodo-20001206-x/grippo-syslog vs syslog_noyear@zenodo-20001206-x/chrono-0.4.46-items | 3,165 | 6.7x | 5.7x | 1.4x to 6.7x | 5.4x | 5.3x | 1.5x to 6.6x | 14 | iso_z@flypaper/grippo-iso-grok vs iso_z@flypaper/chrono-0.4.46-rfc3339 |
| Parse a timestamp | time 0.3.55 | clf@zenodo-20001206-y/grippo-clf vs clf@zenodo-20001206-y/time-0.3.55-description | 11,243 | 5.7x | 5.2x | 1.2x to 5.7x | 6.6x | 6.6x | 1.3x to 6.7x | 8 | iso_z@flypaper/grippo-iso-grok vs iso_z@flypaper/time-0.3.55-rfc3339 |
| Parse a timestamp | speedate 0.19.0 | iso_z@mixed/grippo-iso-grok vs iso_z@mixed/speedate-0.19.0 | 4,039 | 1.4x | 1.4x | 1.3x to 1.6x | 1.5x | 1.5x | 1.5x | 3 | iso_z@flypaper/grippo-iso-grok vs iso_z@flypaper/speedate-0.19.0 |
| Read a user agent | ua-parser 0.2.2 | grippo/user_agent vs ua_parser/user_agent | 14,366 | 1.7x | 1.7x | 1.2x to 1.7x | 1.7x | 1.6x | 1.0x to 1.7x | 3 | grippo/device vs ua_parser/device |
| Read CSV, test input | csv 1.4.0 | grippo-stream vs csv-stream | | 1.5x | 1.5x | | 1.8x | 1.8x | | 1 | grippo-stream vs csv-stream |
| Read CSV | csv 1.4.0 | grippo-stream@campaign-ips vs csv-stream@campaign-ips | 3,789 | 2.2x | 1.6x | 1.1x to 2.2x | 2.2x | 1.7x | 1.2x to 2.2x | 2 | grippo-stream@campaigns vs csv-stream@campaigns |
| Read small CSV files, test input | csv 1.4.0 | grippo vs csv | | 6.3x | 6.3x | | 8.9x | 8.9x | | 1 | grippo vs csv |
| Split a stream into records, test input | a hand-written memchr loop | lf-each-chunk vs lf-memchr-chunk | | 1.9x | 0.9x | 0.7x to 1.9x | 1.3x | 0.9x | 0.6x to 1.4x | 6 | lf-ndjson-each-reuse vs lf-ndjson-memchr |
| Split a stream into records | a hand-written memchr loop | lf@syslog-each-chunk vs lf@syslog-memchr-chunk | 18,996 | 1.4x | 1.2x | 1.1x to 1.4x | 1.4x | 1.1x | 0.7x to 1.4x | 2 | lf@syslog-each-reuse vs lf@syslog-memchr |
| Split a stream into records, test input | a hand-written count loop with the receiver's checks | counted-each-chunk vs counted-hand-checked-chunk | | 1.0x | 1.0x | 0.9x to 1.0x | 1.3x | 1.0x | 0.7x to 1.3x | 2 | counted-each-reuse vs counted-hand-checked |
| Split a stream into records, test input | a hand-written RS split, each value parsed by sonic-rs | seq-each-chunk vs seq-split-sonic-chunk | | 4.8x | 4.0x | 3.3x to 4.8x | 4.1x | 3.5x | 2.9x to 4.1x | 2 | seq-each-reuse vs seq-split-sonic |
| Split a stream into records, test input | a hand-written bracket count | concat-chunk vs concat-hand-chunk | | 7.5x | 6.2x | 4.9x to 7.5x | 8.5x | 7.3x | 6.0x to 8.5x | 2 | concat-reuse vs concat-hand |
| Split a stream into records, test input | serde_json 1.0.157 | array-chunk vs array-serde-chunk | | 11.3x | 5.5x | 3.3x to 11.3x | 10.7x | 5.7x | 3.8x to 10.7x | 4 | concat-reuse vs concat-serde |
| Split a stream into records | serde_json 1.0.157 | array@flypaper-chunk vs array@flypaper-serde-chunk | 2,737 | 13.6x | 6.4x | 3.4x to 13.6x | 16.6x | 7.9x | 4.2x to 16.6x | 12 | concat@suricata-reuse vs concat@suricata-serde |
| Split a stream into records, test input | sonic-rs 0.5.12 reading each value | concat-chunk vs concat-sonic-chunk | | 4.8x | 3.9x | 2.6x to 4.8x | 3.9x | 3.3x | 2.2x to 3.9x | 4 | array-reuse vs array-sonic |
| Split a stream into records | sonic-rs 0.5.12 reading each value | concat@flypaper-chunk vs concat@flypaper-sonic-chunk | 2,737 | 6.8x | 5.7x | 2.8x to 6.8x | 6.9x | 5.9x | 2.4x to 6.9x | 12 | array@suricata-reuse vs array@suricata-sonic |
| Filter JSON records with a CEL expression, test input | sonic-rs 0.5.12 reads, hand-written | wide_absent/lowered vs wide_absent/many | | 14.0x | 1.4x | 0.9x to 14.0x | 12.0x | 1.6x | 1.0x to 12.0x | 28 | eq1/lowered/ecs_fault vs eq1/hand/ecs_fault |
| Filter JSON records with a CEL expression, test input | the cel 0.16.1 crate's interpreter | wide_absent/lowered vs wide_absent/cel-direct | | 24.5x | 12.1x | 1.0x to 24.5x | 17.5x | 9.1x | 1.1x to 17.5x | 28 | eq1/lowered/ecs_fault vs eq1/cel/ecs_fault |
| Filter JSON records with a CEL expression | sonic-rs 0.5.12 reads, hand-written | sessions@flypaper/lowered vs sessions@flypaper/hand | 3 of 2,737 | 1.2x | 1.1x | 0.9x to 1.2x | 1.1x | 0.9x | 0.8x to 1.1x | 2 | suricata@bots-v1/lowered vs suricata@bots-v1/hand |
| Filter JSON records with a CEL expression | the cel 0.16.1 crate's interpreter | sessions@flypaper/lowered vs sessions@flypaper/cel-direct | 3 of 2,737 | 3.7x | 3.4x | 3.2x to 3.7x | 3.2x | 3.1x | 2.9x to 3.2x | 2 | suricata@bots-v1/lowered vs suricata@bots-v1/cel |
| Run a grok pattern list, test input | regex 1.13.2 engine, one regex a pattern, captures reused | grippo vs regex | | 4.6x | 3.1x | 1.7x to 4.6x | 4.1x | 3.1x | 2.1x to 4.1x | 2 | grippo-miss vs regex-miss |
| Run a grok pattern list, test input | regex 1.13.2 RegexSet, then the captures of the first pattern it gives | grippo vs regex-set | | 5.8x | 3.5x | 1.1x to 5.8x | 4.5x | 2.9x | 1.3x to 4.5x | 2 | grippo-miss vs regex-set-miss |
| Run a stock grok pattern, anchored, on a line it matches, test input | regex 1.13.2 engine, one regex a pattern, captures reused | rfc5424-sd vs regex-5424-sd | | 9.2x | 9.1x | 8.9x to 9.2x | 6.4x | 6.6x | 6.4x to 6.8x | 2 | rfc5424 vs regex-5424 |
| Read logfmt, test input | a hand-written byte loop, same fields | grippo vs split-sink | 25 | 2.4x | 2.4x | | 1.4x | 1.4x | | 1 | grippo vs split-sink |
| Read key=value pairs, test input | a hand-written byte loop | pairs vs split-sink | 25 | 2.2x | 2.2x | | 1.6x | 1.6x | | 1 | pairs vs split-sink |
| Read W3C log lines, test input | a hand-written split loop | grippo-stream vs split-stream | | 1.1x | 1.1x | | 1.4x | 1.4x | | 1 | grippo-stream vs split-stream |
| Read W3C log lines, test input | csv 1.4.0 | grippo-stream vs csv-stream | | 1.6x | 1.6x | | 1.8x | 1.8x | | 1 | grippo-stream vs csv-stream |
| Read small W3C logs, test input | csv 1.4.0 | grippo vs csv | | 15.3x | 15.3x | | 21.9x | 21.9x | | 1 | grippo vs csv |
| Read an HTTP message, test input | httparse 1.10.1 | grippo vs httparse | | 1.5x | 1.5x | | 1.4x | 1.4x | | 1 | grippo vs httparse |
| Read an INI file, test input | configparser 3.3.1 | grippo vs configparser | | 1.0x | 1.0x | | 1.0x | 1.0x | | 1 | grippo vs configparser |
| Read a TOML file, test input | toml 1.2.3 | grippo vs toml | | 1.0x | 1.0x | | 1.0x | 1.0x | | 1 | grippo vs toml |
| Read MessagePack, test input | rmpv 1.3.1 | grippo vs rmpv | | 1.1x | 1.1x | | 1.2x | 1.2x | | 1 | grippo vs rmpv |
| Read protobuf (OTLP logs), test input | prost-reflect 0.16.5 | grippo vs prost-reflect | 226 | 1.0x | 1.0x | | 1.1x | 1.1x | | 1 | grippo vs prost-reflect |
| Write parsed fields as JSON, test input | serde_json 1.0.157 Value built by hand, its buffer reused | wide-grippo vs wide-hand-reuse | | 8.1x | 5.3x | 5.1x to 8.1x | 3.9x | 3.9x | 3.7x to 5.2x | 3 | small-grippo vs small-hand-reuse |
| Split a stream into records, test input | rmp-serde 1.3.1 | split-reuse vs rmp-serde | | 2.7x | 2.6x | 2.5x to 2.7x | 2.2x | 3.3x | 2.2x to 3.5x | 3 | split-cut vs rmp-serde-cut |
| Split a stream into records, test input | a hand-written marker walk on rmp 0.8.15 | split-each-reuse vs marker | | 1.0x | 1.0x | 0.9x to 1.0x | 0.7x | 0.9x | 0.7x to 1.0x | 2 | split-each-chunk vs marker-chunk |
| Test an address against a list of networks, test input | a hand-written loop over prepared rules | set/long vs rules/long | | 3.4x | 2.1x | 1.2x to 3.4x | 3.2x | 2.0x | 1.1x to 3.2x | 4 | set/typical vs rules/typical |
| Read a decimal number, test input | std `str::parse::<u64>` | kernel/18 vs std/18 | | 3.2x | 1.5x | 1.1x to 3.2x | 3.0x | 1.5x | 1.2x to 3.0x | 8 | kernel/1 vs std/1 |
| Read a decimal number, test input | std parse of a trimmed Content-Length | http/1 vs http-std/1 | | 2.0x | 1.7x | 1.7x to 2.0x | 1.8x | 1.7x | 1.7x to 1.8x | 4 | http/3 vs http-std/3 |
| Pick the first of 986 CEL rules that matches, test input | two sonic-rs 0.5.12 reads and a HashMap lookup, hand-written | first/absent vs many/absent | | 5.2x | 1.4x | 0.8x to 5.2x | 4.7x | 1.5x | 0.8x to 4.8x | 24 | first/hit_first vs short/hit_first |
| Match a regex, test input | regex 1.13.2 | find-ascii-ci-password vs find-ascii-ci-password-regex | | 4.5x | 1.6x | 0.8x to 4.5x | 3.7x | 2.3x | 1.0x to 4.3x | 17 | captures-regex-tier vs captures-regex-tier-regex |
| Find any of a word list, test input | regex 1.13.2 | find-iter-set-64-miss vs find-iter-set-64-miss-regex | | 5.9x | 2.5x | 1.0x to 5.9x | 6.6x | 2.3x | 1.0x to 7.3x | 44 | find-iter-set-32-regex-tier vs find-iter-set-32-regex-tier-regex |
| Find any of a word list, test input | aho-corasick 1.1.5, default match kind | find-iter-set-17-miss vs find-iter-set-17-miss-ac | | 13.8x | 3.0x | 2.2x to 13.8x | 7.9x | 1.5x | 1.1x to 7.9x | 21 | find-iter-set-32-clustered-lines vs find-iter-set-32-clustered-lines-ac |
| Find any of a word list, test input | aho-corasick 1.1.5, leftmost-first | find-iter-set-64-hit vs find-iter-set-64-hit-ac-lf | | 4.1x | 2.4x | 1.2x to 4.1x | 3.8x | 2.1x | 1.2x to 4.0x | 21 | find-iter-set-17-miss vs find-iter-set-17-miss-ac-lf |
| Run a grok pattern, on a line it matches | regex 1.13.2, captures | syslog.grippo.hit@zenodo-20001206-y vs syslog.regex_reuse.hit@zenodo-20001206-y | 7,957 | 8.8x | 7.1x | 1.8x to 8.8x | 6.6x | 5.6x | 3.3x to 6.8x | 12 | firewall.grippo.hit vs firewall.regex_reuse.hit |
| Run a grok pattern, on a line it matches | grok 2.4.1 (Oniguruma) | syslog.grippo.hit@sotm34 vs syslog.grok_crate.hit@sotm34 | 3,908 | 4.2x | 3.3x | 1.0x to 4.2x | 3.3x | 3.0x | 1.7x to 3.3x | 12 | firewall.grippo.hit vs firewall.grok_crate.hit |
| Run a grok pattern, on a line it doesn't | regex 1.13.2, captures | firewall.grippo.late_miss vs firewall.regex_reuse.late_miss | 3,536 | 6.2x | 1.9x | 1.0x to 15.6x | 4.1x | 1.4x | 1.0x to 4.7x | 9 | syslog.grippo.early_miss vs syslog.regex_reuse.early_miss |
| Run a grok pattern, on a line it doesn't | grok 2.4.1 (Oniguruma) | access.grippo.early_miss vs access.grok_crate.early_miss | 3,582 | 331x | 122x | 6.9x to 384x | 417x | 88.9x | 3.7x to 417x | 9 | kv.grippo.early_miss vs kv.grok_crate.early_miss |
| Run a stock grok pattern, anchored, on a line it matches | regex 1.13.2, captures | access_anchored.grippo.hit@zenodo-20001206-y vs access_anchored.regex_reuse.hit@zenodo-20001206-y | 11,177 | 15.6x | 11.0x | 8.8x to 15.6x | 10.3x | 9.0x | 7.0x to 10.7x | 10 | firewall_anchored.grippo.hit vs firewall_anchored.regex_reuse.hit |
| Run a stock grok pattern, anchored, on a line it matches | grok 2.4.1 (Oniguruma) | syslog_anchored.grippo.hit@zenodo-20001206-x vs syslog_anchored.grok_crate.hit@zenodo-20001206-x | 3,164 | 7.7x | 6.9x | 5.4x to 7.7x | 5.4x | 5.5x | 4.1x to 6.5x | 10 | access_anchored.grippo.hit@sotm34 vs access_anchored.grok_crate.hit@sotm34 |
| Run a stock grok pattern, anchored, on a line it doesn't | regex 1.13.2, captures | access_anchored.grippo.late_miss vs access_anchored.regex_reuse.late_miss | 4,000 | 17.7x | 2.1x | 1.9x to 17.7x | 5.7x | 1.8x | 1.8x to 5.7x | 5 | syslog_anchored.grippo.early_miss vs syslog_anchored.regex_reuse.early_miss |
| Run a stock grok pattern, anchored, on a line it doesn't | grok 2.4.1 (Oniguruma) | access_anchored.grippo.late_miss vs access_anchored.grok_crate.late_miss | 4,000 | 579x | 173x | 46.7x to 579x | 369x | 107x | 27.7x to 369x | 5 | firewall_anchored.grippo.late_miss vs firewall_anchored.grok_crate.late_miss |

`scripts/how_fast.py --table docs/data/how-fast.tsv` prints this table, the jobs where time and instructions disagree, and every loss.

## Techniques

These are the techniques that have won on a bench, and each grind round carries them to the rest of the codebase. The table grows each round.

| Technique | What it does | Where it won (under `crates/grippo/src/sub/`) | Measured gain | The code it needs |
| --- | --- | --- | --- | --- |
| One anchored automaton search for a start-anchored literal set | Searches the whole set in one pass from the start of the line. | PR 83, `strmatch/strmatch/classify.rs` and `plan.rs` | `^(\d)\.(\d)`: 87,855 to 7,900 instructions a pass | N literals tried in turn at one position |
| Teddy for small literal sets | Searches a set of up to 64 literals with Teddy's SIMD buckets, chosen in one place. | PR 115, `strmatch/strmatch/scan.rs` | `find-ascii-ci-set` 981 to 354 and `find-set-2byte` 1,251 to 239 instructions | A literal set of up to 64 patterns searched with Aho-Corasick alone |
| Pick Teddy's buckets by first-byte frequency | Orders a literal set so aho-corasick's Teddy shares a bucket among patterns whose first bytes are alike, scored as Hyperscan's Teddy compiler scores buckets. | `strmatch/strmatch/scan.rs` (`teddy_order`) | 32-word miss 26,831-44,421 to 10,969 instructions in every order, 64-word miss 74,955-93,112 to 19,262 | A literal set handed to Teddy in the caller's order |
| A byte-by-byte test for an anchored ASCII class | Tests one class or literal byte at a time and skips the regex engine. | PR 92, `strmatch/strmatch/classify.rs` | `^[0-7]`: 235 to 82. `^\d\d`: 253 to 89. `^[A-Z]{2}-`: 254 to 77 (instructions a find) | `^` followed by up to 16 ASCII class or literal bytes |
| Take the cache when the iterator is made | Leases the Regex [tier](strmatch.md#tiers)'s search cache at `find_iter` and holds it to the last match. | PR 98, `strmatch/strmatch/plan.rs` | All 276 Regex rows drop 2 to 52 instructions an iteration. Rows losing to fancy-regex by over 2% fall from 115 to 23 | A per-call lease taken inside a loop the caller drives |
| Read a JSON string 64 bytes a step | Finds the closing quote with block masks in place of stopping at every quote or escape. | PR 90, `json/json/closer.rs` | json-file framing: 14,413.9 to 3,547.5 instructions a record (-75.4%) | A scan that stops at every quote or escape |
| Pass field names down the walk as `&str` | Borrows each name for the walk in place of owning or cloning a key per value. | PR 105, `formats/format/tree.rs` | TOML -7.4%, MessagePack -19.4%, protobuf -15.1% in instructions. With glibc's malloc cache off: -15.8%, -31.7%, -23.8% | A walker that owns or clones a key per value |
| Quote header names once | Builds the quoted field names when the header is read and reuses them for every record. | PR 108, `parser/parse/columns.rs` | W3C -27.4% and CSV -52.2% in instructions a record | Names fixed for a stream and quoted per record |
| Name a generated column from a table | Reads `column_<n>` and `col_<n>` from a table of 256 names built on first use, in place of writing the digits and checking the text as UTF-8 for each field of each record. A column past the table is spelled out on the stack as before. | `formats/format/csv.rs` | CSV parser alone 1,931 to 905 instructions a line (-53%), `ParsePlan("csv")` 3,348 to 2,322 (-31%), `instr_csv` `grippo_columns` 1,563,400 to 802,100 a pass (-48.7%) | A column name written and validated for every field of every record |
| Find a value's end a word at a time | Tests eight bytes at once for a byte of 0x20 or less: subtracting 0x21 from each byte borrows into a top bit that was clear. | PR 124, `parser/parse/w3c.rs` | W3C 50,387 to 39,996 instructions a pass (-20.6%), under the hand split's 41,579 | A loop testing one byte at a time for a space or control byte |
| Jump to the next delimiter with `memchr2` | Finds the next `=` or backslash in a CEF extension with `memchr2`, walks back over the key alone, and flags escapes and path bytes as it goes so plain keys and values skip their second pass. | PR 129, `formats/format/cef.rs`, then `leef.rs` | CEF parser 8,890 to 6,244 instructions a line (-29.8%), now 25.0% under a hand split's 8,322. `auto` -18.3%, named chain -16.7%. LEEF parser 6,425 to 2,764 (-57.0%), now 26.0% under a hand split. `auto` -34.9%, named -35.8% | A byte-at-a-time scan that walks back from every `=` |
| Check a line's keys as UTF-8 once | Checks the bytes that hold a line's keys as UTF-8 in one call and borrows each key from that text, checking a key alone only where the run isn't valid. | `core/path.rs` (`KeyRun`), used by `formats/format/cef.rs`, `kv.rs`, `query.rs` and `prometheus.rs` | CEF parser 6,243 to 5,712 instructions a line (-8.5%), `Kv` pairs -4.9%, query strings 1,897.6 to 1,787.6 (-5.8%), Prometheus lines 1,877.2 to 1,758.5 (-6.3%) | A `from_utf8` call for every key |
| A fast parser for the subset it can prove equal | Uses the Pratt parser where it gives ANTLR's tree, ANTLR everywhere else, with a 32-level depth guard. | PR 106, `expr/expr/fallback.rs` | CEL parse -79.3% in instructions by default, -83.0% with `expr-cel-pratt` | A slow general reader with a fast subset that can be proved equal |
| Native steps for a grok list with unanchored patterns | Runs lowered patterns on native steps when the list was held on the regex for speed alone. | PR 64, `grok/grok/parser.rs` | OpenSSH sample: 4,685 to 1,765 instructions a line. Misses: 712 to 555 | A lowered plan held back by a gate that cost speed and nothing else |
| A held repeat | Runs a repeated group straight through, most passes first and none given back, when nothing after it can start where a pass starts. A choice inside it is picked by its first byte. | `grok/grok/plan.rs` and `grippo-macros/src/codegen.rs` | `^%{SYSLOG5424LINE}$`: 8,569 to 3,723 instructions a line with no structured data (-56.6%), 21,788 to 4,410 with it (-79.8%), against 18,139 and 20,797 for the regex crate | A repeated group of choices, or a repeat inside a repeat, left to the step interpreter |
| Skip the DFA pass on a settled anchored miss | Takes the miss from the first-try steps and skips the lazy DFA pass. | PR 70, `grok/grok/plan.rs` | Anchored misses: 166 to 332 instructions against 335 to 481 for the regex crate's `captures_read` | Two engines rejecting the same input |
| Lex once | Shares one token list across the lowering, nesting, rewrite and reads passes. A macro error is told apart from the first error, with no second parse. | PR 71 and PR 74, `expr/expr/lex.rs` and `fallback.rs` | -4.4% with the fallback and -9.6% without it (PR 71). A further -4.2% on the fallback compile (PR 74), all in instructions | The same text read more than once per compile |
| A sorted index with binary search in place of a hash map | Finds or adds a path by binary search and builds no map for an empty plan. | PR 80 and PR 77 | A set of 1,000 rules over 55 paths: -3.04% in instructions (PR 80). An empty read plan builds with no allocation (PR 77: -0.75% on the fallback compile) | Small key sets hashed with SipHash, or built when empty |
| Anchored markers first | Tests the start of the line against the anchored markers, then searches the others only as far as they can sit. | The detector, in the Detecting a format section below | A 1 KB line nothing claims: 1,611 to 95.7 ns. With 16 grok formats registered: 2,532 to 95.7 ns | A whole-line search for something that can only sit at the start |
| One tree of a record's names, built in one pass | Finds each key below its parent in one hash table, so a record's names are grouped once and the JSON is written over the tree. The one-pass writer below leaves it the records whose names aren't grouped. | `record/record/fields/tree.rs` | `instr_fields_json`, Callgrind instructions a record: wide 401,929 to 152,395 (the `serde_json::Value` build is 333,762), mid 34,151 to 21,965, small 11,298 to 9,164. 1 or 2 fields: 2,596 to 2,604 | Names regrouped at every level of the output |
| Lowercase a short name on the stack | Folds a name of up to 64 bytes into a stack buffer and compares it there, in place of a new lowercased string. | `formats/format/http.rs`, with `kernel/lower.rs` shared by `text/domain.rs`, `text/html.rs`, `xml/xml/mod.rs` and scrub | HTTP 16,291 to 12,843 instructions a pass (-21.2%), now under httparse's 14,797 | A `String` from `to_ascii_lowercase` for every header name and content type |
| Copy 16 bytes of a string and test the same 16 | Copies a block of the string to the output and tests that block for a quote, a backslash or a control byte, so a string with nothing to escape is one pass. A string of 8 to 15 bytes takes two overlapping loads and a shorter one a byte table. The first escape moves the rest to a cold path that reserves the worst case once. The same loads say whether a byte past ASCII was there, so only that string gets a UTF-8 check. SSE2 on x86_64 and a portable loop elsewhere. | `kernel/kernel/json.rs`, used by `core/escape.rs`, `record/record/fields.rs`, `record/record/json.rs` and `xml/xml/tape.rs` | `instr_json_write`, instructions a record, write only: xml-events 61,674 to 48,447, xml-docs 303,788 to 254,900, json-small 8,890 to 7,930, json-mid 22,262 to 18,317, json-wide 205,086 to 172,337, logfmt 4,841 to 3,924. Every field of a Sysmon record as a string: 9,713, against 16,021 for json-escape-simd 3.1.3, which is faster past 64 bytes and where a string holds an escape | A scan for the next escape, then a copy of the run before it |
| Write the JSON over the names as they arrive | Keeps the objects the previous name left open, closes those the next name isn't under and opens the rest. A second value under a key puts a `[` where the first began, and a value with names below it takes `{"#text":` there, each one `insert` into the output. A record the pass can't place is written by the tree, with the same bytes. | `record/record/fields/stream.rs`, with `fields/tree.rs` as the fallback | `instr_json_write`, instructions a record, write only, after the string kernel: xml-events 48,447 to 32,886, xml-docs 254,900 to 217,524, json-small 7,930 to 5,601, json-mid 18,317 to 12,913, json-wide 172,337 to 155,067, logfmt 3,924 to 2,964. Parse and write together fall 5.1% to 14.9%. `serde_json::to_string` of the same JSON is 29,062, 99,576, 5,972, 10,635, 98,043 and 2,771 | A tree built to group names a parser already wrote together |
| A scan for one-byte delimiters | Reads one-byte `key=value` delimiters with a scan that skips the multi-byte check. | `formats/format/kv.rs`, in the key=value delimiters section below | Against the per-byte `starts_with` check: 1 KB miss 1,236 to 666 ns, 1 KB hit 965 to 594 ns (27 Nov 2026) | A multi-byte reader given one-byte delimiters |
| Read a fixed-width head as two 64-bit words | Checks every digit and literal of `YYYY-MM-DDTHH:MM` at once with one XOR, one add and one OR, and one multiply leaves each digit pair's value. | `field/time/iso.rs` and `kernel.rs` | iso_z 550.5 to 430.8, iso_offset 578.7 to 464.2, invalid_iso 284.0 to 214.0 instructions | A digit-at-a-time read of a fixed-width numeric layout |
| Read the usual tail at fixed positions | Reads two-digit seconds, the fraction as one word and a `Z` or `+hh:mm` zone at fixed places, and hands any other tail to the general reader. | `field/time/kernel.rs` | iso_z 681.6 to 576.1 for the fixed places, then 430.8 to 381.9 for the word reads (instructions) | A general reader walking a tail that nearly always has one layout |
| Compile a format once into steps | Builds a format's steps with the format, so a parse walks the steps and never re-reads the format. | `field/time/strptime.rs` and `layout.rs` | strptime clf 1,605.9 to 1,324.5 instructions. Java syslog rows -8% to -11% | A format string read again on every call |
| Sum a short integer's digits in line | Checks and sums up to 18 ASCII digits eight at a time in `int()`, where the standard library's `i64` parse is an out-of-line call. | `expr/expr/program.rs` | Twelve `int()` filters over one column, Callgrind net of setup: JSON 6,779 to 6,251 instructions an iteration (-7.8%), field list 8,901 to 8,373 (-5.9%), XML 11,238 to 11,179 (-0.5%, its EventID has 4 digits) | A `str::parse::<i64>` on text of 18 digits or fewer in a hot filter |
| Stop the one pass at the answer | A yes or no call tests each term of an AND or OR as its field is read, and stops at the first one that settles it. `eval` and `outcomes` still read every field, since they tell false from an error. | `matches` in `expr/expr/program.rs`, `record/record/json/keyed.rs` | Three-term filters over real logs, instructions a record: an endpoint agent's 16,648 to 6,486, against 7,281 for sonic-rs reads that stop at the first false term, and Filebeat's 7,445 to 6,132 against 12,425 | A filter that reads every field before it tests the first |
| Read a fixed clock, year, offset and fraction as words | Reads `HH:MM:SS`, a four-digit year and a trailing `+hhmm` offset as one word each in the CLF, syslog and RFC 2822 kernels, the way the ISO head is read. | `field/time/kernel.rs` | syslog_noyear 395.1 to 359.1, clf 421.4 to 360.4, http_date 456.0 to 407.9, splunk_n 461.3 to 442.1, invalid_clf 468.3 to 409.3 instructions | A digit-at-a-time read of a clock, year or offset that has one layout |
| Map a layout table onto the word-read kernels | Looks a compiled strptime or Java layout up in one table of kernels, so a pattern that spells the CLF, syslog, RFC 2822 or `yyyy-MM-dd HH:mm:ss z` layout reads through the word-read kernels. | `field/time/kernel.rs` and `java.rs` | clf strptime 1,329.5 to 379.4, invalid_clf strptime 1,856.6 to 429.3, syslog_noyear Java 1,518.3 to 360.5, invalid_syslog Java 2,318.5 to 426.5, java_z 1,986.0 to 551.9, rfc2822_named 1,042.2 to 354.1 instructions | A format string that spells a layout a kernel reads, sent to the general reader |
| Make each kernel an `inline(never)` function | Keeps `Kernel::read` a jump to its kernel. Inlined, LLVM hoists the constants the kernels share into `read` and adds two `add` fixups to every call. | `field/time/kernel.rs` | ymd_hms_utc 324.4 to 327.4 (+0.9%) with the kernels inlined, 321.4 outlined, 3.0 under the start (instructions) | A dispatch over several kernels compiled into one function |
| Return a read's result in one slot | A reader writes its `Result<Stamp, TimeError>` into the caller's return slot and leaves by a jump. `parse` holds no frame, a kernel miss or a refused field is a tail call to a cold function with the same result type, and `parse_value` calls a reader of its own for each kind of number it doesn't read inline. `objdump -d` of `parse` shows no `push` and no `call`, and every arm ends in a `jmp`. | `field/time/mod.rs`, `kernel.rs` and `iso.rs` | Instructions a call: splunk_n 425.3 to 378.6, ymd_hms_utc 287.4 to 265.4, clf 308.8 to 281.6, syslog_noyear 279.5 to 250.7, iso_z 375.8 to 346.1, invalid_ymd_hms 361.3 to 305.3, invalid_clf 383.0 to 331.7, epoch_float 225.5 to 171.0, epoch_int 143.0 to 131.0. 34 of the 36 grippo arms take fewer and none more (12 Dec 2026) | A kernel's answer copied through two or three value types on its way out, and a frame that saves the registers of the largest reader |
| Say why a read refuses where its test fails | A reader returns `Result<Placed, Refusal>` from the test that failed, and the caller leaves by a tail call to the range error for that reason, so no second function works the cause out again. A text that is neither a date and time nor a date alone is a jump to a function of its own. A count in seconds, milliseconds or microseconds is built in the caller by jiff's constructor for the unit, with the range tested first so the constructor's own test folds away and the seconds test ahead of the other two. A float of seconds is rounded to a count by one `cvtsd2si` and tested by dividing back. | `field/time/kernel.rs`, `iso.rs` and `mod.rs` | Instructions a call: invalid_ymd_hms 305 to 232, invalid_syslog 294 to 226, invalid_clf 332 to 255, invalid_http_date 348 to 273, invalid_form_iso 133 to 111, epoch_int 131 to 78, epoch_int_ms 140 to 91, epoch_int_us 138 to 93, epoch_float 171 to 111. No grippo arm takes more, to the 2 instructions the zone rows move between two builds (12 Dec 2026) | A refusal that returns a bare no and works the cause out in a second function, and a two-part constructor on a path whose caller is large |
| Place a name's scope a level at a time and stop where it settles | Places each key against the scope paths and exceptions from the level above, keeps the levels the last name shared, and stops reading the path at the first level no rule can change below. XML builds an element's key list only when a name is read. | `scrub/scrub/scope.rs`, `scrub/scrub/mod.rs` and `record/record/xml.rs` | Scoped XML scrub, Callgrind net of setup: 452,980 to 390,045 instructions an event (-13.9%), 1.3% over the walk before scoped paths. The XML walk alone -1.4%, the unscoped scrub 0.0% and all four W4 steps +0.1% | A whole path rebuilt and matched against every rule for each name |
| Plan a record's edits with no list unless one is needed | Reads the names an edit pass leaves from the fields themselves unless a list or object is replaced whole, builds the fields-gone list only then, keeps a walk's event and survivor lists in the scratch and marks up to 64 fields seen on the stack. | `record/record/fields.rs`, `scrub/scrub/record.rs`, `walk.rs` and `mod.rs` | Callgrind net of setup, instructions a record: `fields-clean` 37,270 to 35,909 (-3.7%), `fields-secret` 53,957 to 51,712 (-4.2%), W3 `scrub` 78,772 to 77,501 (-1.6%), no other `instr_scrub` row over +0.3%. Allocations a record: `fields-clean` 8.0 to 3.0, `fields-secret` 25.0 to 16.0, `json200-clean` 1.0 to 0.0, W3 `scrub` 9.4 to 4.1 | A `Vec` or `vec![false; n]` built for each record, for a plan that is empty on a clean record |
| Read for a name only where one can sit | Reads a line for a credential name up to its last separator, as past it only the value of a `name=` is one, and reads it whole where it holds a `name=`. Under `except_fields` a key is placed against the exceptions only where one may mask, and a value's path only where its last key could be an exception's. | `scrub/scrub/field/mod.rs`, `json.rs` and `walk.rs` | Instructions a call: `value-tail` 41,379 to 31,383 (-24.2%), `text-plain` 18,482 to 14,085 (-23.8%), `text-keyword` 36,403 to 25,478 (-30.0%), 20 exceptions on a Windows event record 68,700 to 2,600, a clean `Fields` or `Value` up to +0.6% | A walk over a whole line for a name no pair could read, and a list of path levels built twice a record |
| One digit-word kernel for short numbers | Checks and reads up to 19 ASCII digits as one or two 8-digit words and a byte for each digit after them, so `int()`, the time fraction and `Content-Length` share one reader. The word steps are two nested `if let`s: a word loop added 5 instructions to a short `int()` and a `cold_path` hint added 9 to 19. | `kernel/kernel/digits.rs`, with `expr/expr/program.rs`, `field/time/kernel.rs` and `formats/format/http.rs` | Instructions a call against `str::parse` (floor 30): 1 digit 53 against 74, 4 digits 83 against 101, 8 digits 67 against 145, 18 digits 104 against 309. HTTP 12,843.0 to 12,636.0 (-1.6%). `int()` over 8 to 18 digits -21 to -27 (-2.3% to -3.0%), over 1 to 7 digits -1. Twelve `int()` filters: JSON 6,249.0 to 5,997.0 (-4.0%), field list 8,376.0 to 8,124.5 (-3.0%), XML 11,186.9 to 11,174.9 (-0.1%) | A `str::parse` on a short digit run, or a digit-word step copied into each reader |
| Hold a reader's count by value | `TimeReader` holds the count of its first format as a `Count` enum beside its `Arc`, set when it is built, so the jump on it tests no range and loads nothing through the `Arc`. A count is UTC whatever the record says. | `field/time/reader.rs` and `kernel.rs` | Reader rows, Callgrind instructions a call: epoch_int 130 to 76, epoch_int_ns 157 to 84, epoch_int_auto 167 to 97, epoch_uint_ms 144 to 85 | A reader that reads its format and a count unit through the `Arc` for every number, or walks its formats, zone and scope for a count that has none |
| Round a float with the processor's own conversion | `float::nearest` is `cvtsd2si` (`_mm_cvtsd_si64`, in the SSE2 baseline) and `round_ties_even` elsewhere. A float of seconds below 2^33 times 10^6, rounded, is a count of microseconds, and dividing it back is the test that the float is that decimal. The size test on the count is the range test of jiff's constructor, so that folds away. Past 2^52 the product rounds to a whole step and the count can be one off, so the refusal branch tries the counts either side. The one `unsafe` block is the intrinsic. | `kernel/kernel/float.rs` and `field/time/kernel.rs` | epoch_float 111 to 97 parse_value and 151 to 93 reader, epoch_float_ms 178 to 99 and 205 to 93 (instructions a call) | A saturating `as i64`, a `to_int_unchecked` with an `assert_unchecked` to give the range back, and the sign handled in the half that rounds |
| Gate every per-record entry over one cold call | A public entry is an `#[inline(always)]` gate that matches the kind of value, tests the plan and runs the kernel in registers, and leaves by one `#[inline(never)]` call that takes the number or the slice itself. `parse` tests ISO and a count in its gate, and a caller that reads text as a step of something longer takes `parse_at`, an out-of-line body with no frame. | `field/time/mod.rs`, `reader.rs` and `iso.rs` | Instructions a call: value_epoch 209 to 135 `parse_value`, 196 to 134 reader. invalid_form_iso 111 to 94, invalid_iso 186 to 174, invalid_ymd_hms 232 to 225, epoch_int_ns 133 to 128. A hit builds its answer in the caller and a miss is a jump | An entry compiled as a call that takes a `&Value`, so the caller stores the value to memory and the callee tests the plan again |
| Refuse with a `Copy` error | A refused read returns a `TimeError` of fixed phrases and field names, with no `Box` and no `String`, so the caller's drop of it is no code. A format that doesn't build is a `FormatError`, which no reader returns. | `field/time/error.rs`, `strptime.rs`, `java.rs` and `chrono_format.rs` | Instructions a call: invalid_ymd_hms 225 to 190, invalid_iso 174 to 139, invalid_form_iso 94 to 70 and any_after_3 1,454 to 1,337. A read that succeeds takes 6 fewer on most arms (`epoch_s_frac` 260.4 to 254.4, Callgrind) | A jiff error behind a `Box<dyn Error>`, dropped through `drop_glue::<TimeError>`, `free` and a count of the `Arc` it held |
| Read a count's fraction from the words the whole part came from | `read_epoch` checks the first 8 digits as one word and hands it on, the next word holds the rest of the whole part, the point and the fraction of a text up to 16 bytes, and a longer fraction is one more read. A unit keeps the places finer than itself. | `field/time/kernel.rs` and `mod.rs` | epoch_s_frac 399 to 260 instructions a call | Two integer reads of the digits on each side of the point, and a general reader for the text |
| Format an integer with `format_into` | Writes a whole number into a `NumBuffer`, an uninitialised byte array on the stack, in place of `write!` through `fmt` or a divide-by-10 loop. | `core/number.rs` (`NumberText`), `record/record/fields.rs`, `field/time/mod.rs` and `render.rs`, `framing/io/write.rs` | `NumberText` Int 302.3 to 102.1 and UInt 353.0 to 147.0 instructions. RFC 3339 render 1,388.7 to 1,118.5, epoch ms 891.0 to 282.0, epoch s 854.0 to 392.0. Every native number a sink takes: `instr_msgpack` -1.16%, `instr_protobuf` -0.93%, `instr_fields_json` wide -1.00% and mid -0.50% | `write!(out, "{n}")` or a digit loop for an integer |
| A run loop per stream split | Ends every whole record in a buffer in one loop with a kernel per split, and leaves the step machine only a frame it can't end there. | `framing/io/scan.rs`, in the Stream splits section below | MessagePack 992.0 to 818.0 instructions a record, 468.3 to 358.4 in chunks. Octet counting 279.7 to 160.4 in chunks. JSON splits -2.9% to -9.0% | A step built and matched for every record |
| A table for a one-byte marker | Reads a MessagePack marker's head length, length width and kind from 256 entries built from `rmp::Marker::from_u8` at compile time. | `framing/frame/msgpack.rs` | Measured with the run loop, in the MessagePack rows above | A decoder call through `io::Read` for every marker |
| Keep a MessagePack walk's state in registers | The walk holds its depth in a local, skips a string, binary or extension body the buffer holds without storing its length, and counts an item off its container with a plain decrement. | `framing/frame/msgpack.rs` (`Pack::run`) | Instructions a call on the build host, 17 Dec 2026: `split-chunk` 112,107 to 90,019 (-19.7%), `split-each-chunk` 93,071 to 75,466 (-18.9%), now under the marker walk's 77,804. `split-reuse` 644 to 567 | A depth and a body length written to the scanner's state for every marker, and a saturating decrement |
| Write a rewritten value into the sink's buffer | Lends the sink's arena to a closure that appends the value, so an unescaped, case-folded or re-encoded value is made in place with no `Vec` for the sink to copy and free. The arena is a `Vec` (tier B, the buffer you build in, reused across records), `Cow` stays tier B and the escaped-value reader `Raw` is a borrowed view. CSV doubled quotes still build a `Vec`: carrying the cell through the shared reader cost +8.9% on `instr_csv`. | `parser/parse/sink.rs` (`field_with`) and `fields.rs`, used by `formats/format/ndjson.rs`, `kv.rs`, `protobuf.rs`, `toml.rs` and `grok/grok/mod.rs` | Allocation calls for a parse into warm buffers, one rewritten value then two: ndjson escape 2 and 3 to 1 and 1, logfmt escaped quote 1 and 2 to 0 and 0, grok `lowercase` and `uppercase` 1 and 2 to 0 and 0. `Kv` pairs 1,788.8 to 1,689.6 instructions a line (-5.5%), with the glibc malloc cache on or off | A `Vec` built from a borrowed slice only for the sink to copy it |
| Walk a chain of literals and class runs | Finds a pattern such as `([a-z]+)=([0-9]+)` with no regex engine: each run ends in one place, so one walk from a start gives the match and its groups. The search goes from literal to literal and reads back over the run before it. A pattern fixed only at its end (`\w+=\S+$`) is scanned back from there. A run its class doesn't end, such as the `.*?` of `"(.*?)"`, ends at the text after it where no other end would match if that one fails. `is_match` drops what a pattern can do without at its ends. An endless run such as `\w+` reads the characters of two bytes from a 256-byte table. One of three bytes or more, unless the class holds them all as `.` does, and a search whose starts keep failing, go to the regex engine, from the place the walk got to. | `strmatch/strmatch/chain.rs`, `kernel/kernel/run.rs` | Against the regex engine on a firewall log line, `(\w+)=(\S+)`: `find_iter` 23,360 to 10,535 instructions (-54.9%) and `captures_iter` 23,342 to 8,408 (-64.0%). `\w+=\S+$` under Java's `$`: 633.6 to 450.0 a line (-29.0%). `[^ ]+$` under Java's and PCRE's `$`: 1,099.0 to 390.0 (-64.5%). Against the regex crate on lines of German, French and Polish, `find` of `\w+`: 875 to 1,063 instructions against 293 to 325. Over 1,000 web server lines, `"(.*?)"`: `captures` 12,280,000 to 974,000 (-92.1%) and `find` 1,878,000 to 451,000 (-76.0%). Over 1,000 sshd lines, `is_match` of `.*password.*`: 256,000 to 32,500 (-87.3%) | A regex engine for a pattern with one way to match, and a second pass for its groups |
| Read a found string once | Takes a string's end, its control bytes and its escapes from one scan, and turns text that is all ASCII into a `&str` with no UTF-8 check. `from_utf8` runs only where a byte has its high bit set. | `json/json/paths.rs`, `kernel/kernel/quoted.rs` (`text`) and `record/record/json/keyed.rs` | `Paths` small `get4` 4,608 to 3,196 instructions (-30.6%), `get1f` 2,222 to 1,144 (-48.5%), `first4` -29.8%, `last4` -29.5%. Record-side JSON filters in the W1 to W7 suite -1.7% to -16.4%, no arm up more than 0.30% | A found string scanned for its end, again for its escapes and again for its UTF-8 |
| Match a member's key on its quoted bytes | Compares a key with the record's quoted bytes, closing quote first, a word at a time, where a node holds up to 8 plain keys. A byte table ends numbers and literals, and the string scan says whether every escape is plain. The string scan is inlined into the walk and the ASCII test steps 32 bytes. | `json/json/paths.rs`, `kernel/kernel/quoted.rs` (`string_end`, `text`) and `core/path.rs` (`same_bytes`, `escapes_ok`) | `Paths` small `get4` 3,196 to 2,261 instructions (-29.3%), `get1f` 1,144 to 893 (-21.9%), wide `get4` 7,884 to 6,776 (-14.1%). Every row of `instr_paths_small` at or under its best checked sonic-rs row. Record-side JSON filters in the W1 to W7 suite -2.1% to -17.8% against the build before both changes, worst rise +0.19% | A key found by binary search on every member, and a found string's escapes decoded to be checked |
| Walk a masked array with no buffer | Skips a child that no wanted slot leads to as the array walk advances, and finds the last wanted child once, where the walk collected the wanted children into a `Vec` for every array. | `json/json/paths.rs` (`Walk::array`) | `mask` over 8 wide records 9,762 to 9,736 instructions (-0.27%), and the `Vec` per array is gone | A `Vec` built to filter a list that is read once |
| Read a key and a string value with the vector scan | Finds a key's closing quote with the kernel scan that stops at a quote, a backslash or a control byte, then checks the key as UTF-8, which reads ASCII in vector steps. `memchr2` and a byte loop did both before. A string value ends at the same scan with no control stop. A key that holds a backslash or a control byte, or has no closing quote, takes the old path and fails where it did. The walk's loop is kept out of line, because inlined into `read` a 185-member record takes 5% more instructions. | `json/json/keys.rs` (`key_end`, `top_level`), `json/json/paths.rs` (`quote_at`, `scalar_end`) and `kernel/kernel/quoted.rs` (`stop`) | `KeyIndex::read` over the 185-member `json-wide` record 62,336 to 36,886 instructions (-40.8%), `json-mid` 2,960 to 2,423 (-18.1%), `json-small` 1,685 to 1,422 (-15.6%), `json-escaped` 1,584 to 1,264 (-20.2%). `Paths` reads that end a string value the same way fall 0.3% to 6.5% and `repeated_key` 4.2% to 8.2% | One stop set for a key and a string value, and a loop small enough to hold its state in registers across the scan calls |

One technique has a decision and no measured win yet: nominating a dialect by its literal key. It moves into the table when a bench shows a gain.

## What lost on a bench

These lost on a bench and stay out.

| Tried | Where | What it cost |
| --- | --- | --- |
| sonic-rs dropped into the old NDJSON parser | JSON | 7 to 60% slower than serde_json. The parser around it was the problem, so we rebuilt the parser |
| Each grok branch inlined as a block | compiled grok | About 10% slower on syslog, no faster on the access log |
| A run's first 4 bytes by table before the vector steps | class runs | Gave back the whole gain on a line of tokens (68.2 against 57.7 ns) |
| Time kernels inlined into the dispatch | timestamps | +0.9%: LLVM hoists shared constants and adds two fixups a call |
| A word loop and a `cold_path` hint in the digit kernel | `int()` | +5 and +9 to 19 instructions on a short number |
| CSV doubled quotes through the shared value reader | CSV | +8.9% on `instr_csv` |
| The detector's prefilter off | format detection | Gave back the mixed-stream gain (1,081 against 926 ns) |
| A MessagePack length read as one word of the four bytes after the marker, shifted by its width | MessagePack split | `split-each-chunk` 85,066 to 96,266 instructions (+13%): the bounds test and the short-buffer fallback cost more than the width tests they replace |
| A state byte that says whether the kernel may run, an entry byte in the plan and a 128-byte test for the first line | stream splits | One LF record a call 184.6 to 145.6 instructions, but NDJSON chunks through `frame` +2.0%, lines under 64 bytes +1.9% and MessagePack with a new state each call +4.8% |
| The first line found by `memchr`, the block loop out of line | LF and NUL splits | One LF record a call 184.6 to 172.3 instructions, but chunks of lines under 64 bytes through `frame` +2.0% |
| The same, with the caller's closure moved into the block loop | LF and NUL splits | One LF record a call 184.6 to 158.3 instructions, but chunks through `frame_each` +13.7% |
| Seconds tested first in a reader's count gate, the other units behind cold hints | epoch counts | `epoch_int` reader 73 to 71 instructions, but milliseconds +4.8%, microseconds +6.1%, nanoseconds +7.7% and `Auto` +6.5%. Without the hints the compiler builds the same jump table |

## What a primitive costs

Each primitive runs on a line it matches and one it doesn't, at 64, 256 and 1,024 bytes. The fit is a fixed cost plus a cost per byte. `cost::of("field.IPV4")` returns the same figures in code. This run is from 28 Nov 2026, on the tuned build with PGO and BOLT trained on the bench.

| Primitive | Fixed, ns | Per byte, ns | At 256 B, ns |
| --- | --- | --- | --- |
| `memchr` | 2.4 | 0.006 | 4 |
| `memmem` | 3.3 | 0.030 | 11 |
| an 8-byte literal at a known place | 0.7 | 0 | 1 |
| UTF-8 check of the line | 1.6 | 0.021 | 7 |
| Aho-Corasick, 16 words | 29 | 1.46 | 402 |
| lazy DFA, find | 26 | 1.44 | 394 |
| field `TIMESTAMP_ISO8601` | 11 | 0 | 11 |
| field `IP`, an IPv4 address | 70 | 0.002 | 70 |
| field `IPV6` | 192 | 0 | 193 |
| field `NOTSPACE` | 4.3 | 0.029 | 12 |
| one-pass DFA, captures | 32 | 2.83 | 756 |
| PikeVM, captures | 28 | 21.6 | 5,570 |
| backtracking, captures | 75 | 3.23 | 901 |
| stock `syslog` parser | 54 | 0 | 54 |
| stock `cri` parser | 32 | 0 | 32 |

Against the default release build at e3f6a98, a day earlier, the tuned build took 10 to 60% off the parsers and grok rows (`syslog` 54 ns against 98, grok on an access line 293 against 737 at 256 B). The lazy and one-pass DFAs were the same on both: the lazy DFA reads a byte in about 1.4 ns. A fixed cost has moved by 2x between two runs of the same code, which is why we compare in 2x bands.

One row went the other way on the tuned build: `WINPATH` read its path a byte at a time, and that loop went from 0.27 to 0.84 ns a byte. It now finds each segment's end with `memchr3`, at 0.02 ns a byte.

Two things to read from it. The lazy DFA costs about 1.4 ns for every byte it reads, so anything that reads a whole line before deciding pays that. And a typed field such as a timestamp or an IP address costs a flat 11 to 192 ns, because it stops at the field's end.

The first run of this table found the [field scanners](field.md) decoding every ASCII byte as UTF-8: `NOTSPACE` cost 5.7 ns a byte and `WORD` 6.2. Reading ASCII bytes directly took `NOTSPACE` to 0.93.

The tier budgets are indicative ns a call on a haystack of about 200 bytes, from `crates/grippo/benches/strmatch.rs`: 30 for `Byte`, 200 for `Literal` and 500 for `LiteralSet`. `Regex` and `Backtracking` have none. `StrMatcher::cost()` returns the table row for a matcher's engine.

## Grok against PCRE2-JIT

PCRE2 with its JIT is the fastest regex engine we know of for capture-heavy patterns, so it's the bar for grok. The arm here runs the regex's lazy DFA to reject, then PCRE2-JIT anchored to capture. The harness lives outside the repo: PCRE2 isn't a grippo dependency.

Hit times on fixed lines, ns:

| Pattern | Start (27 Nov) | After the class tables | After the lazy-run skip | PCRE2-JIT bar |
| --- | --- | --- | --- | --- |
| combined access log | 1,637 | 929 | 958 | 670 |
| timestamp, level, message | 836 | 397 | 401 | 302 |
| firewall deny line | 1,378 | 1,276 | 1,031 | 696 |
| flow pair | 548 | 377 | 336 | 275 |

The changes, in order:

- A pattern that starts with `^` searches forward only. 12-16% off hits.
- Each character class keeps its ASCII members as a 128-bit table, so an ASCII byte costs a shift and a mask. A run of "anything but newline" ends at the next newline, found with `memchr`. 19-44% off hits.
- A lazy run like `%{DATA}` steps over bytes that can't end it, without trying an end at each. 19% off the firewall line.

Misses stayed level with the bar throughout, because both arms reject with the same DFA pass.

Three of the four hits beat the bar once a parser with one pattern tried its steps from the start of the line, before the DFA runs. The flow pair didn't:

| Pattern | Hit, ns | Bar, ns | Real lines, ns per line | Bar, ns per line |
| --- | --- | --- | --- | --- |
| combined access log | 489 | 620 | 622 | 853 |
| timestamp, level, message | 178 | 306 | 168 | 421 |
| firewall deny line | 491 | 678 | 1,303 | 853 |
| flow pair | 371 | 303 | - | - |

Unbounded, this made misses 2 to 13 times slower: steps that fail backtrack through every alternative, where the DFA rejects in one pass. So the first try runs on a small work budget, and each parser keeps a score of recent lines. A run of misses turns the first try off, and lines that match from the start turn it back on. With that, misses came back to within 1.15x of the bar.

A mixed stream is the hard case: a hit now and then keeps the first try on, and each miss between pays for it. The pattern below retries at every space, `^%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}$`, and the miss is a line of words with no number at its end (29 Nov 2026, bench host, PGO and BOLT, one core, medians of 3 rounds, widest spread 0.11), us:

| Line | 256 B | 1 KB | 4 KB |
| --- | --- | --- | --- |
| a miss, first try off | 0.36 | 1.43 | 5.73 |
| the same miss among hits, first try on | 0.79 | 2.44 | 9.02 |
| one hit then four misses, steps / regex | 1.55 / 1.74 | 5.84 / 6.04 | 23.0 / 23.2 |
| a matching line of words, steps / regex | 2.72 / 5.21 | 10.8 / 20.3 | 43.1 / 81.4 |
| a line that matches by a second branch, steps / regex | 20.6 / 13.8 | 81.2 / 55.0 | 324 / 220 |

The budget counts a byte scanned as 1 and a step run or an end tried as 16. A first try gets 2 for each byte of the line plus a fixed part for the pattern. When a step cost 1 the miss among hits took 9.8, 38.7 and 154.7 us, 27 times the miss alone. A first try that runs out counts 16 against the score, so two in a row turn it off.

Two costs are left. A matching line with an end to try at every space spends more than a first try gets, so it runs after the DFA and takes 14% longer than it did (2.39, 9.34 and 37.4 us). A line the steps give up on after the DFA located it costs about 1.5 times the regex, where it cost 6.7 times.

A vectorised search may load up to one vector width past the bytes a scan asks to read, never past the line. That is a constant per call and isn't counted against the budget.

On the regex path the steps get 64 for each byte of the line instead of 2. A line that spends it, or that the steps leave in doubt, takes the regex's captures too.

A lone pattern's required literals turn a line away before any regex pass when one of them is missing. The literal with the rarest byte, by regex-syntax's byte frequency ranks, is looked for first, because it's the likeliest to be missing. Lines of another format take 31% fewer instructions on the grok bench's `combined_apache` case and 20% fewer on `cisco_fw_106023` (16 Dec 2026). A line that holds the rare literal and misses later pays for one more search, so `flow_pair` late misses take 35.8% more instructions. Each check keeps a score and switches off once its misses outweigh the lines it turns away, then tries one line in 32 to come back on.

On the tuned build with PGO and BOLT the hits come down again (28 Nov 2026, 3 rounds, medians of rounds 2 and 3, the flow pair's 28% apart). The bar wasn't rebuilt that way, so these sit beside the table above, not against it:

| Pattern | Hit, ns | The same pattern on the regex, ns |
| --- | --- | --- |
| combined access log | 452 | 2,937 |
| timestamp, level, message | 129 | 859 |
| firewall deny line | 399 | 1,699 |
| flow pair | 253 | 970 |
| syslog line | 173 | 1,494 |

regexr picks an engine per pattern, the one crate we know of that does, so it got the same lines (27 Nov 2026, bench host, hit times):

| Pattern | grippo, ns | regexr, ns | its engine |
| --- | --- | --- | --- |
| timestamp, level, message | 175 | 11,650 | PikeVM |
| firewall deny line | 584 | 78,489 | PikeVM |
| flow pair | 284 | 65,810 | PikeVM |

It chose its PikeVM for each, with or without its JIT, and didn't build the access log or syslog patterns. On a line that fails early it's quicker than grippo's steps, 17-26 ns. Late misses on the flow pair take 64 us. It isn't a second picker for grok captures.

## Against the regex and grok crates

`regex` and `grok` are what a Rust developer installs for this job. `crates/grippo/benches/vs_crates.rs` runs five rules, and the anchored stock spelling of three, on grippo and on both over [real logs](performance.md#the-logs).

- `regex` runs each rule's expansion, with the field lookarounds dropped as the grok bench drops them. It runs as `captures`, which builds a `Captures` on every call, and as `captures_read` over locations kept between calls.
- `grok` runs the rule's text on its pattern library and Oniguruma, the C engine it defaults to. Its `regex` feature isn't benched: the README says that engine "does not support backtracking, so many patterns are unusable".

A hit is a line the rule takes, up to 4,000 lines a file, and the table counts the different ones. `hit` mixes every source and `hit@SOURCE` is one alone. A late miss starts like the rule and fails part way in. An early miss shares no text with it, and is the same Suricata JSON events for every rule.

| Rule | Pattern | Late misses |
| --- | --- | --- |
| syslog | `%{SYSLOGLINE}` | none, as no real line fails part way in |
| access | `%{COMBINEDAPACHELOG}` | NASA's common-format lines, which stop at the byte count |
| firewall | `%{CISCOFW106023}` | the same firewalls' other messages |
| kv (FortiGate) | `srcip=%{IP:srcip} srcport=%{INT:srcport} srcintf="%{DATA:srcintf}" dstip=%{IP:dstip} dstport=%{INT:dstport} dstintf="%{DATA:dstintf}"` | events with a bare interface or no port |
| iptables | `IN=%{WORD:in} .*SRC=%{IP:src} DST=%{IP:dst} LEN=%{INT:len} .*PROTO=%{WORD:proto} SPT=%{INT:spt} DPT=%{INT:dpt}` | ICMP, which has no ports |

These five are unanchored, so they measure the step interpreter and the lazy DFA. grippo has compiled code for the stock rules in one spelling, `^%{NAME}$`, and the `_anchored` rows run that. There a firewall line loses its `%ASA-n-nnnnnn: ` tag first, as `CISCO_TAGGED_SYSLOG` drops it.

The firewall rule reads 3,328 events and only 488 different lines, one of them 2,839 times, so its rows back no headline. Eight SotM34 lines aren't in the syslog rows. They're an attack on `rpc.statd` whose raw bytes aren't UTF-8, and the two crates read a `str`. grippo reads the bytes: `%{SYSLOGLINE}` ends the message at the first of them and `^%{SYSLOGLINE}$` rejects the line, as the regex does.

`vs_crates check` puts each line of these sets through every engine. They take and reject the same lines and write the same fields, and the command exits non-zero if an engine fails to build or differs on one line. One binary holds every engine, so a gap between them isn't a gap between two builds.

### The crates in time, instructions and mallocs

<details>
<summary>Nanoseconds and instructions a line, every rule on every engine</summary>

| Rule and lines | Lines | grippo | regex | regex, locations reused | grok crate |
| --- | ---: | ---: | ---: | ---: | ---: |
| syslog hit | 18,977 | 231 ns, 3,647 | 1,908 ns, 22,998 | 1,854 ns, 22,826 | 919 ns, 11,282 |
| syslog early miss | 3,582 | 451 ns, 5,327 | 484 ns, 5,559 | 453 ns, 5,385 | 8,108 ns, 84,348 |
| syslog hit@sotm34 | 3,908 | 213 ns, 3,482 | 1,885 ns, 23,789 | 1,814 ns, 23,617 | 909 ns, 11,376 |
| syslog hit@zenodo-20001206-x | 3,164 | 224 ns, 3,677 | 1,736 ns, 21,499 | 1,696 ns, 21,327 | 939 ns, 10,857 |
| syslog hit@zenodo-20001206-y | 7,957 | 233 ns, 3,621 | 2,016 ns, 24,201 | 2,024 ns, 24,029 | 943 ns, 11,492 |
| syslog hit@secrepo | 3,948 | 233 ns, 3,842 | 1,766 ns, 20,947 | 1,713 ns, 20,776 | 895 ns, 11,159 |
| access hit | 17,670 | 547 ns, 6,977 | 3,731 ns, 38,464 | 3,635 ns, 38,292 | 1,717 ns, 21,051 |
| access late miss | 4,000 | 96 ns, 929 | 306 ns, 3,810 | 278 ns, 3,636 | 28,928 ns, 387,427 |
| access early miss | 3,582 | 35 ns, 368 | 71 ns, 573 | 38 ns, 399 | 11,781 ns, 153,359 |
| access hit@zenodo-20001206-x | 3,949 | 539 ns, 7,060 | 3,967 ns, 41,464 | 3,857 ns, 41,292 | 1,867 ns, 22,716 |
| access hit@zenodo-20001206-y | 11,177 | 535 ns, 6,970 | 4,002 ns, 40,724 | 3,864 ns, 40,552 | 1,758 ns, 21,938 |
| access hit@sotm34 | 2,544 | 520 ns, 6,895 | 2,598 ns, 28,002 | 2,574 ns, 27,830 | 1,318 ns, 16,387 |
| firewall hit | 488 | 1,290 ns, 9,085 | 2,363 ns, 33,233 | 2,360 ns, 33,064 | 1,227 ns, 16,011 |
| firewall late miss | 3,536 | 15 ns, 236 | 124 ns, 1,146 | 94 ns, 972 | 1,833 ns, 20,932 |
| firewall early miss | 3,582 | 24 ns, 262 | 111 ns, 1,280 | 81 ns, 1,106 | 7,196 ns, 80,198 |
| kv hit | 3,512 | 866 ns, 6,577 | 2,385 ns, 22,023 | 2,402 ns, 21,846 | 912 ns, 11,070 |
| kv late miss | 50 | 49 ns, 817 | 122 ns, 1,302 | 91 ns, 1,128 | 730 ns, 7,855 |
| kv early miss | 3,582 | 36 ns, 442 | 73 ns, 763 | 44 ns, 589 | 249 ns, 1,657 |
| iptables hit | 3,887 | 1,496 ns, 10,735 | 4,552 ns, 51,603 | 4,570 ns, 51,429 | 1,925 ns, 19,484 |
| iptables late miss | 108 | 19 ns, 373 | 332 ns, 1,927 | 296 ns, 1,753 | 7,229 ns, 74,874 |
| iptables early miss | 3,582 | 36 ns, 448 | 73 ns, 687 | 45 ns, 513 | 357 ns, 2,310 |
| syslog_anchored hit | 18,977 | 139 ns, 2,079 | 1,530 ns, 18,559 | 1,473 ns, 18,387 | 944 ns, 11,325 |
| syslog_anchored early miss | 3,582 | 10 ns, 182 | 46 ns, 505 | 19 ns, 331 | 2,847 ns, 28,090 |
| syslog_anchored hit@sotm34 | 3,908 | 124 ns, 1,982 | 1,521 ns, 19,228 | 1,444 ns, 19,056 | 928 ns, 11,410 |
| syslog_anchored hit@zenodo-20001206-x | 3,164 | 119 ns, 2,027 | 1,376 ns, 17,400 | 1,301 ns, 17,228 | 910 ns, 10,889 |
| syslog_anchored hit@zenodo-20001206-y | 7,957 | 137 ns, 2,087 | 1,568 ns, 19,336 | 1,516 ns, 19,164 | 948 ns, 11,521 |
| syslog_anchored hit@secrepo | 3,948 | 138 ns, 2,200 | 1,380 ns, 17,215 | 1,303 ns, 17,043 | 933 ns, 11,126 |
| access_anchored hit | 17,670 | 256 ns, 3,554 | 3,577 ns, 34,896 | 3,415 ns, 34,724 | 1,729 ns, 21,063 |
| access_anchored late miss | 4,000 | 10 ns, 207 | 201 ns, 1,348 | 171 ns, 1,174 | 5,534 ns, 76,460 |
| access_anchored early miss | 3,582 | 9 ns, 183 | 45 ns, 505 | 19 ns, 331 | 1,519 ns, 19,509 |
| access_anchored hit@zenodo-20001206-x | 3,949 | 252 ns, 3,520 | 3,738 ns, 37,692 | 3,761 ns, 37,520 | 1,885 ns, 22,730 |
| access_anchored hit@zenodo-20001206-y | 11,177 | 231 ns, 3,560 | 3,761 ns, 36,947 | 3,608 ns, 36,775 | 1,742 ns, 21,949 |
| access_anchored hit@sotm34 | 2,544 | 245 ns, 3,573 | 2,463 ns, 25,339 | 2,421 ns, 25,167 | 1,326 ns, 16,413 |
| firewall_anchored hit | 488 | 210 ns, 3,848 | 1,859 ns, 31,775 | 1,850 ns, 31,606 | 1,215 ns, 15,831 |
| firewall_anchored late miss | 3,536 | 15 ns, 200 | 73 ns, 585 | 40 ns, 411 | 713 ns, 5,547 |
| firewall_anchored early miss | 3,582 | 9 ns, 183 | 44 ns, 505 | 19 ns, 331 | 1,603 ns, 11,263 |

</details>

These rows come from the `how_fast.py` run [above](#against-what-youd-otherwise-use-job-by-job), as medians of 7 repeats. The grok row of the [README](../README.md#how-fast) rests on the `_anchored` hits: 9 to 16 times faster than the regex crate on 7 to 11 times fewer instructions.

A line on grippo makes no malloc on any rule, whether it matches or not (4,000 lines a rule, counted under jemalloc, 26 Dec 2026). The regex crate makes one a line through `captures` and none through reused locations. The grok crate makes 3 to 4.

One rule is slower than the grok crate. A firewall hit takes 1,290 ns against 1,227, on 1.8 times fewer instructions, and its anchored spelling takes 210. A FortiGate hit is 1.05 times faster than the grok crate and an iptables hit 1.3 times.

Not run: arm64, PGO and BOLT, and `grok` on its `regex`, `fancy-regex` or `pcre2` engines.

```sh
cargo bench -p grippo --bench vs_crates --features grok --no-run    # cargo prints the executable's path
vs_crates check                                                     # every engine against grippo, line by line
scripts/bench_vs_crates.py --exe vs_crates --pin 0 --warmup 45      # ns, CPU ns and instructions a record
scripts/bench_vs_crates.py --exe vs_crates --allocs --records 4000 --repeats 2   # malloc calls, needs libjemalloc
```

The bench reads the corpus at the path its crate was built from and the fetched logs from the [corpus cache](testing.md), so a binary copied to another host needs both there.

## Public patterns on real logs

`crates/grippo/examples/instr_real.rs` runs [rules other projects publish](../crates/grippo/benches/common/public_rules.tsv), whole, on the same logs. An iteration is one line. Each pattern and list runs over every source of a log mixed and over each source it matches a line of, and those are its cases.

- `regex`: every match of 14 of logalize's 15 patterns, as no line matches `date-4`, on syslog, access and firewall lines, beside the regex crate's `find_iter`.
- `words`: every match of logalize's four word lists on syslog lines as written, and of two CRS file-name lists on access lines, ignoring case.
- `sshd`: CrowdSec's 16 sshd patterns in its order, on the text of `sshd` lines one of them takes and on those none takes.

<details>
<summary>Every pattern and list: its top case, the middle and the range over the logs</summary>

| Job | Against | Top case | Its lines | Time | Middle | Range | Instructions | Middle | Range |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| regex rfc3339 | regex 1.13.2 | regex/rfc3339/syslog/grippo vs regex/rfc3339/syslog/regex | 1,302 of 18,996 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex time | regex 1.13.2 | regex/time/syslog@zenodo-20001206-y/grippo vs regex/time/syslog@zenodo-20001206-y/regex | 7,958 of 7,958 | 1.0x | 1.0x | 0.8x to 1.0x | 1.0x | 1.0x | 0.9x to 1.0x |
| regex date-1 | regex 1.13.2 | regex/date-1/access@zenodo-20001206-y/grippo vs regex/date-1/access@zenodo-20001206-y/regex | 21 of 11,243 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex date-2 | regex 1.13.2 | regex/date-2/access@zenodo-20001206-y/grippo vs regex/date-2/access@zenodo-20001206-y/regex | 11,243 of 11,243 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 0.9x to 1.0x |
| regex date-3 | regex 1.13.2 | regex/date-3/syslog@sotm34/grippo vs regex/date-3/syslog@sotm34/regex | 2,473 of 3,925 | 1.0x | 1.0x | 0.9x to 1.0x | 1.0x | 1.0x | 1.0x |
| regex duration | regex 1.13.2 | regex/duration/firewall@bots-v1/grippo vs regex/duration/firewall@bots-v1/regex | 10 of 3,562 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex ipv4-address | regex 1.13.2 | regex/ipv4-address/firewall/grippo vs regex/ipv4-address/firewall/regex | 14,682 of 14,684 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex ipv6-address | regex 1.13.2 | regex/ipv6-address/syslog@zenodo-20001206-y/grippo vs regex/ipv6-address/syslog@zenodo-20001206-y/regex | 112 of 7,958 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex mac-address | regex 1.13.2 | regex/mac-address/firewall@bots-v1/grippo vs regex/mac-address/firewall@bots-v1/regex | 45 of 3,562 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex url | regex 1.13.2 | regex/url/access/grippo vs regex/url/access/regex | 10,152 of 22,723 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| regex path | regex 1.13.2 | regex/path/syslog@zenodo-20001206-x/grippo vs regex/path/syslog@zenodo-20001206-x/regex | 921 of 3,165 | 0.9x | 0.9x | 0.8x to 0.9x | 0.9x | 0.9x | 0.8x to 0.9x |
| regex uuid | regex 1.13.2 | regex/uuid/firewall@bots-v1/grippo vs regex/uuid/firewall@bots-v1/regex | 2,889 of 3,562 | 1.0x | 1.0x | 1.0x | 1.0x | 0.9x | 0.9x to 1.0x |
| regex logfmt-general | regex 1.13.2 | regex/logfmt-general/firewall/grippo vs regex/logfmt-general/firewall/regex | 7,556 of 14,684 | 1.0x | 1.0x | 0.9x to 1.0x | 1.0x | 1.0x | 0.8x to 1.0x |
| regex logfmt-string | regex 1.13.2 | regex/logfmt-string/firewall@bots-v1/grippo vs regex/logfmt-string/firewall@bots-v1/regex | 3,562 of 3,562 | 1.0x | 1.0x | 0.9x to 1.0x | 1.0x | 0.9x | 0.9x to 1.0x |
| words bad | regex 1.13.2 | words/bad/syslog@zenodo-20001206-x/grippo vs words/bad/syslog@zenodo-20001206-x/regex | 399 of 3,165 | 1.8x | 1.4x | 1.3x to 1.8x | 1.8x | 1.6x | 1.5x to 1.8x |
| words bad | aho-corasick 1.1.5, default match kind | words/bad/syslog@zenodo-20001206-x/grippo vs words/bad/syslog@zenodo-20001206-x/ac | 399 of 3,165 | 5.2x | 3.4x | 2.6x to 5.2x | 3.3x | 2.4x | 2.1x to 3.3x |
| words bad | aho-corasick 1.1.5, leftmost-first | words/bad/syslog@zenodo-20001206-x/grippo vs words/bad/syslog@zenodo-20001206-x/ac-lf | 399 of 3,165 | 1.4x | 1.2x | 1.2x to 1.4x | 1.4x | 1.3x | 1.2x to 1.4x |
| words good | regex 1.13.2 | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/regex | 2,558 of 3,165 | 2.0x | 1.6x | 1.3x to 2.0x | 2.0x | 1.7x | 1.4x to 2.0x |
| words good | aho-corasick 1.1.5, default match kind | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/ac | 2,558 of 3,165 | 3.1x | 2.7x | 2.0x to 3.1x | 1.7x | 1.7x | 1.5x to 2.1x |
| words good | aho-corasick 1.1.5, leftmost-first | words/good/syslog@zenodo-20001206-x/grippo vs words/good/syslog@zenodo-20001206-x/ac-lf | 2,558 of 3,165 | 2.5x | 1.8x | 1.6x to 2.5x | 2.7x | 2.1x | 1.9x to 2.7x |
| words info | regex 1.13.2 | words/info/syslog@zenodo-20001206-y/grippo vs words/info/syslog@zenodo-20001206-y/regex | 1,338 of 7,958 | 1.1x | 1.0x | 1.0x to 1.1x | 1.1x | 1.0x | 1.0x to 1.1x |
| words info | aho-corasick 1.1.5, default match kind | words/info/syslog@sotm34/grippo vs words/info/syslog@sotm34/ac | 28 of 3,925 | 7.9x | 5.9x | 5.8x to 7.9x | 5.0x | 4.9x | 4.3x to 5.1x |
| words info | aho-corasick 1.1.5, leftmost-first | words/info/syslog@secrepo/grippo vs words/info/syslog@secrepo/ac-lf | 358 of 3,948 | 1.1x | 1.1x | 1.0x to 1.1x | 1.1x | 1.1x | 1.1x |
| words warning | regex 1.13.2 | words/warning/syslog/grippo vs words/warning/syslog/regex | 210 of 18,996 | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x | 1.0x |
| words warning | aho-corasick 1.1.5, default match kind | words/warning/syslog@sotm34/grippo vs words/warning/syslog@sotm34/ac | 8 of 3,925 | 7.7x | 5.9x | 5.5x to 7.7x | 5.0x | 4.8x | 4.7x to 5.0x |
| words warning | aho-corasick 1.1.5, leftmost-first | words/warning/syslog@zenodo-20001206-y/grippo vs words/warning/syslog@zenodo-20001206-y/ac-lf | 202 of 7,958 | 1.0x | 1.0x | 0.9x to 1.0x | 1.1x | 1.1x | 1.1x |
| words restricted-files | regex 1.13.2 | words/restricted-files/access@zenodo-20001206-y/grippo vs words/restricted-files/access@zenodo-20001206-y/regex | 14 of 11,243 | 1.0x | 1.0x | 1.0x | 0.5x | 0.5x | 0.5x |
| words restricted-files | aho-corasick 1.1.5, default match kind | words/restricted-files/access@zenodo-20001206-x/grippo vs words/restricted-files/access@zenodo-20001206-x/ac | 575 of 3,949 | 1.8x | 1.7x | 1.5x to 1.8x | 2.0x | 2.1x | 2.0x to 2.1x |
| words restricted-files | aho-corasick 1.1.5, leftmost-first | words/restricted-files/access/grippo vs words/restricted-files/access/ac-lf | 589 of 22,723 | 1.6x | 1.6x | 1.5x to 1.6x | 2.0x | 2.0x | 2.0x |
| words lfi-os-files | regex 1.13.2 | words/lfi-os-files/access@zenodo-20001206-y/grippo vs words/lfi-os-files/access@zenodo-20001206-y/regex | 10 of 11,243 | 1.0x | 1.0x | 1.0x | 0.5x | 0.5x | 0.5x |
| words lfi-os-files | aho-corasick 1.1.5, default match kind | words/lfi-os-files/access/grippo vs words/lfi-os-files/access/ac | 612 of 22,723 | 1.6x | 1.6x | 1.5x to 1.6x | 2.1x | 2.1x | 2.0x to 2.1x |
| words lfi-os-files | aho-corasick 1.1.5, leftmost-first | words/lfi-os-files/access/grippo vs words/lfi-os-files/access/ac-lf | 612 of 22,723 | 1.6x | 1.5x | 1.5x to 1.6x | 2.1x | 2.1x | 2.0x to 2.1x |
| sshd hit | regex 1.13.2 engine, one regex a pattern, captures reused | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/regex | 2,391 | 1.9x | 1.9x | 0.8x to 4.7x | 2.1x | 2.2x | 1.3x to 4.7x |
| sshd hit | regex 1.13.2 RegexSet, then the captures of the first pattern it gives | sshd/hit@zenodo-20001206-y/grippo vs sshd/hit@zenodo-20001206-y/set | 2,391 | 2.5x | 2.4x | 0.9x to 6.0x | 2.4x | 2.4x | 1.4x to 5.5x |
| sshd miss | regex 1.13.2 engine, one regex a pattern, captures reused | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/regex | 3,318 | 10.1x | 8.4x | 3.8x to 13.9x | 11.7x | 10.4x | 7.2x to 14.9x |
| sshd miss | regex 1.13.2 RegexSet, then the captures of the first pattern it gives | sshd/miss@secrepo/grippo vs sshd/miss@secrepo/set | 3,318 | 1.6x | 1.5x | 1.4x to 1.6x | 1.7x | 1.7x | 1.6x to 2.2x |

</details>

## A format as a spec against hand-written code

The same line, three ways, at 256 bytes:

| Line | Hand-written or dissect, ns | Grok on the step plan, ns | Gap | Grok with steps first, ns | Gap |
| --- | --- | --- | --- | --- | --- |
| CRI container log | 41 | 597 | 14.5x | 235 | 5.3x |
| syslog, RFC 5424 | 102 | 651 | 6.4x | 286 | 2.9x |
| access log | 218 (dissect) | 1,128 | 5.2x | 737 | 3.4x |

Most of the first grok figure was the lazy DFA reading the whole line before the steps run, about 370 ns of the 597. The rest is the step interpreter.

That decided two things. A parser with one pattern tries its steps first, before the DFA (above). And the compiled back end, which writes each format as straight-line Rust at build time, is where the fixed cost goes. Dissect, a delimiter-only spec, reads the access log in 218 ns flat. There's no hand-written access-log parser to set it against.

With steps first, the per-byte cost of a CRI hit fell from 1.47 ns to 0.03, so the line doesn't pay for its length, and what's left is the fixed cost. The access log keeps 0.41 ns a byte, from the quoted user agent its steps walk.

## What a grok parser costs, before you run it

A grok pattern you write has no row in the table, so `Parser::cost` prices it from the steps it lowers to. `Grok::explain` prints the figure beside each pattern. The prices come from five more rows, each a small pattern measured whole (27 Nov 2026):

| Row | What it measures | Hit, ns |
| --- | --- | --- |
| `grok.base` | one literal: the call, the first try and the UTF-8 check | 22, plus 0.02 a byte |
| `grok.steps` | 32 steps, so each step past the first | 9.5 |
| `grok.settled` less `grok.unsettled` | a field whose end depends on what follows, such as a timestamp before a space | 64 |
| `grok.run` | a class run, per byte | 1.08 |

A hit costs the base, each further step, each field's scanner, each settled end, and per byte the rate of the pattern's last open-ended step. On most lines that step takes the bytes that make one line longer than another. A miss on a pattern anchored at the start fails at its first step. Any other pays the DFA over the line.

Priced against measured, at 256 bytes:

| Pattern | Priced, ns | Measured, ns | Ratio |
| --- | --- | --- | --- |
| CRI container log | 221 | 235 | 0.94 |
| syslog, RFC 5424 | 279 | 286 | 0.97 |
| access log | 580 | 737 | 0.79 |
| `^%{WORD}=%{INT} %{NOTSPACE}$` | 373 | 372 | 1.00 |

A test holds each one inside a 2x band of its measured row. The first try at pricing per byte used the slowest run anywhere in the pattern, and priced CRI at 2.4x, because its one-byte `[FP]` isn't what grows. Two things to read from the rows: a step costs about as much as a fast field scanner, and settling an end costs as much as six steps.

## How close the price gets

Over a wider set the price ranks well and misses in both directions. For 753 corpus patterns, on 32 ASCII lines each drawn from the pattern's own regex (27 Nov 2026, bench host), 75% were priced within 2x of their measured time. The median price was 0.68 of measured, and the price put two patterns in the right order 89% of the time. The worst misses ran the other way: an unanchored pattern on a long line such as `File does not exist: %{URIPATH}` took 2.5 us against a price of 74 ns, because lines the steps hand to the regex aren't priced. Lines drawn across all of Unicode did far worse, 14% within 2x, for the same reason: a non-ASCII byte where a class decides sends the line to the regex.

So we timed the regex itself: each corpus pattern's expansion on regex-automata's meta engine, on lines drawn from it with any Unicode allowed (28 Nov 2026, bench host). A hit costs 7-20 ns a byte from the 10th to the 90th percentile, 9.3 at the median. The table's `meta_captures` row, one small regex at 2.8 ns a byte, prices them at a third of that, 9% within 2x. Scaling the row's byte rate by the pattern's capture groups gets 91% within 2x and ranks 94% of pairs right.

That's the price of a pattern on the regex, and `explain` prints it. A line a native pattern hands over pays about the same, but one price per parser can't say which lines those are.

## How much of a rule corpus runs on native steps

The README counts the patterns of a rule corpus that run on the native scanners. The corpus is the distinct grok patterns of one pipeline project's call sites, at its commit 4a4e07dc. It stays with its owner and isn't in this repo. A row is the string literal that opens a `cached_grok!` or `cached_grok_mapped!` call, unescaped, with the first site it appears at, as `pattern<TAB>source`.

Each row builds with `Dialect::Oniguruma`, unknown names read as `.+?`, the default span and grippo's library. A row the linear build refuses builds again through `backtracking_pattern`. The command below prints the counts, and on grippo at ad2caadf (6 Dec 2026) they were:

| Where the row runs | Rows |
| --- | --- |
| native steps, `Tier::Field` | 2,415 |
| the regex tier | 7 |
| backtracking, once a caller opts in | 20 |
| no build | 3 |

The 3 that don't build are two with a `%{GREEDYDATA:...\]` reference that never closes, and one whose expansion no engine compiles.

```sh
env GRIPPO_GROK_CORPUS_FILE=rows.tsv cargo nextest run -p grippo --features backtracking --no-capture lenient_corpus_file_tally
```

That prints `TALLY rows=2445 native=2415 regex=7 backtracking=20 failed=3`. `GRIPPO_GROK_CORPUS` and `GRIPPO_GROK_WHOLE_CORPUS` hold the rows in the variable itself, and an environment string stops at 128 KiB, under this corpus's 621 KB. The test they feed also fails on a row that doesn't build.

grippo's `EMAILLOCALPART` is the grok library's ECS definition: dot-separated runs of RFC 5322 `atext`, the first at most 64 characters and each after at most 62. It leaves out ECS's cap of 64 runs, because the cap multiplies the NFA states of an access-log pattern eightfold.

## Long grok lists

A long list was where grok fell over. One parser holding the first 1, 10 and 100 corpus patterns, on the 382 reference lines (27 Nov 2026, bench host), took 32, 63 and 56,948 ns a line. A list of 1,000 didn't build: its combined regex passed the 10 MB limit regex-automata sets on an NFA.

The list went to the regex. A profile put most of the time in the PikeVM, and taking each match's captures from its pattern's regex changed nothing. The search had dropped to the PikeVM because the lazy DFA's cache, 2 MiB by default, filled: with 4 MiB the same 100-pattern search took 19 ns a line.

Three changes followed, in order:

- A grok parser allows the larger of 2 MiB and 64 KiB per pattern for that cache, and the 100-pattern list takes 102 ns a line.
- The NFA limit grows with the list, so 400 patterns build and take 1,221 ns a line, and 1,000 take 3,150.
- The whole corpus, 2,418 patterns, then aborted at its first line: captures on the combined regex ran on its PikeVM, which sizes slots for every pattern's groups and asked for 316 GB. So each match takes its captures from its pattern's regex.

With all three, 100, 1,000 and 2,418 patterns take 66, 74 and 74 ns a line. Every reference line matches the first corpus pattern, which flatters a list, so read these as the cost of the search, not of a typical miss.

A list paid for those per-pattern regexes at build, though a line the native steps settle never reads them, and parsed each pattern again for each reader. They now build on the first record that needs them, and each pattern is parsed once. `instr_grok_list`'s `cold-list` builds three sshd patterns that lower to native steps and parses a line. It fell from 57.2M to 30.1M instructions under Callgrind (16 Dec 2026), against 11.9M for the regex crate doing the same.

A list whose patterns all start with `^` and lower to native steps keeps its regex as their fallback only, so it builds on meta's NFA engines and buys the lazy or dense DFA once the bytes searched repay it. `cold-5424` builds the stock RFC 5424 pattern and parses a line. It fell from 2,762,205 to 2,125,782 instructions an iteration (bench host, 20 Dec 2026), against 2.74M for the regex crate. `cold-list`'s patterns are unanchored, so its regex still builds with the lazy DFA its pair's plan reads, and it didn't move (29,399,087 to 29,412,085).

A list whose patterns all start with `^` or end with `$` has needs tables that turn a line of another product away from its first or last 64 bytes. At 16 bytes a line with a good timestamp and no level got through to the regex, and `iso_level_message-late_miss` took 705 instructions against 555 now and 567 for the regex crate. Such a table read every state a line could reach when built, which cost 3.8M instructions for `^%{TIMESTAMP_ISO8601}...`, 20M for `%{CISCOFW106023}` and 34M for `%{SYSLOG5424LINE}`, and the first line to ask built them. A table now reads its first row at build and each other entry when a line first walks it, and the tables wait for the 40th line that asks. `cold-5424-stray` fell from 40.42M to 7.21M instructions, `iso_level_message-other` from 179.9 to 173.0 and `rfc5424-stray` from 35,040 to 34,733 a line (bench host, 20 Dec 2026). The wait is short because the lines that wait run the regex, and about 60 of them buy its DFA, which a table then leaves idle. A wait of 64 lines cost `iso_level_message-other` 8%, against 3.8% fewer instructions for a wait of 40.

Each pattern in a list builds its own compiled regex, so building costs memory in step with the list's length: `%{WORD:a} %{INT:b}` peaks at about 500 KB a pattern, 630 MB for 1,000 of them.

### Lists against the same patterns apart

A short list could lose to its patterns tried one `Grok` at a time. Two sshd formats, a timestamp and level format, `%{COMBINEDAPACHELOG}` and `%{COMMONAPACHELOG}` in one list took 54,448 instructions a line on NASA's web log of July 1995, against 9,426 apart (22 Dec 2026, release build, a build host). The combined regex read each line from any start, and its lazy DFA filled its 2 MiB cache 54 times in 60,000 lines. About 70% of the time went on building DFA states and not on reading.

A list now asks each pattern that can start with the line's first byte, at the line's start alone, and rules patterns out by the literals they need before any search. The combined DFA runs where two or more patterns would read the whole line, and a list of up to 64 patterns drops it when a fill of its cache reads less than it cost to build.

Instructions a line, 0.5.10 and this release (bench host, 26 Dec 2026). One line in 97 is held to the same pattern and the same bytes of fields both ways:

| `instr_grok_list` case | Before | Now | Apart |
| --- | ---: | ---: | ---: |
| `five`: the list above | 61,495 | 10,603 | 9,249 |
| `five-tagged`: a tag before each line | 62,316 | 16,247 | 13,187 |
| `iso-access`: its last three | 41,168 | 9,648 | 8,758 |
| `access`: its last two | 10,982 | 8,352 | 7,325 |
| `access-tagged`: combined lines, a tag before each | 12,616 | 13,652 | 11,482 |
| `none-match`: its first three | 2,257 | 2,270 | 1,968 |
| `one-on-regex`: a pattern that doesn't lower, then `access` | 25,611 | 9,563 | 7,903 |
| `syslog`: five sshd formats on sshd lines | 11,351 | 6,309 | 7,352 |
| `ten-short`: ten short unanchored patterns on sshd lines | 2,554 | 2,737 | 10,488 |

A list takes 14% to 74% less than the same patterns apart on the sshd lines and 10% to 23% more on the web ones.

Apart, formats that all start at one place stop at the first that matches. The `ten-short` patterns start anywhere, so apart each is asked and the earliest match kept.

A later pattern wins if its match starts earlier. So a list whose first pattern matches past the line's start costs up to asking every pattern. Over 750 generated lists on Loghub and NASA lines, the worst took 1.9 times as long as asking every pattern alone, against about 250 times before.

### Building a grok list once

A list built from text and used once takes more instructions than the regex crate. `cold-list` builds three sshd patterns and parses a line in 19.4M against 11.9M, with nine tenths of it in `GrokBuilder::build`. A lone stock format skips most of that: `cold-5424` takes 1.75M against 2.70M.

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

The first line the regex is asked about is the 33rd and the needs tables are built on the 73rd. That build is the first-ask cost on the anchored rows. It adds about 7M to the syslog and combined rows and 15.4M to the error row. The unanchored rows don't move between 64 and 200 lines, so no engine is bought in that range.

Each lookaround pattern is built with the list, so one fancy-regex rejects fails the build and not a record.

## Compiled at build time

`grok!` writes a pattern as Rust when your crate builds. The same lines, three ways, ns (27 Nov 2026, `cargo bench -p grippo --bench macros_compiled --features glob,grok,format-cri,format-syslog`):

| Line | Bytes | `grok!` | Built at run time | Hand-written |
| --- | --- | --- | --- | --- |
| CRI container log | 64 | 85 | 202 | 40 |
| CRI container log | 256 | 108 | 224 | 40 |
| CRI container log | 1,024 | 125 | 237 | 40 |
| syslog, RFC 5424 | 64 | 132 | 244 | 90 |
| syslog, RFC 5424 | 256 | 133 | 234 | 94 |
| syslog, RFC 5424 | 1,024 | 150 | 253 | 93 |

Compiled code takes 41 to 58% off the run-time path. It's 1.4 to 1.6x the hand-written syslog parser, and 2.1 to 3.1x the hand-written CRI one.

Two changes got it here. The first profile put 70% of a compiled CRI line in one place: working out where the timestamp ends. A space can sit inside an ISO 8601 timestamp or right after one, so that end is settled per line by walking a small DFA over the timestamp. That DFA was built lazily, which costs a cache borrow and a check on every byte.

It's built ahead as a full table where it fits in 1 MB, so each byte is one lookup. That took 18% off the CRI line at 256 bytes.

The second was misses. A miss checked that the whole line was UTF-8 before saying no, so a miss on a 1 KB line cost 52 ns. Bytes after the point where the pattern failed can't change the answer, so it checks the bytes before that point and stops. A miss is 12-24 ns whatever the length, against 18 ns built at run time.

## The stock formats, compiled

The stock formats get the same code, generated ahead. `^%{SYSLOGLINE}$` against itself given a library, which turns the generated code off, two runs each (27 Nov 2026, `grok.stock.syslogline` and `grok.steps.syslogline` in the costs bench), ns:

| Line | Generated | Steps |
| --- | --- | --- |
| hit, 64 B | 118 | 215-269 |
| hit, 256 B | 123 | 220-271 |
| hit, 1 KB | 146-149 | 238-295 |
| miss | 28-35 | 17-21 |

Filling 8 capture slots where a pattern needs no more, not all 32, then took another 13-14% off those hits, in both of two back-to-back pairs. Misses moved 5-22%, inside this host's noise. A hit runs about 1.8 times faster than the steps.

A miss cost more at first, 29-36 ns against 17-21, and a profile put 38% of it in settling a timestamp's end on a line with no timestamp. The field's scanner runs first, and a miss takes 17-21 ns, level with the steps.

What the compiler takes grew in five steps:

- A run that can give characters back, which the regex backtracks into, compiles to a loop over its ends from the longest down.
- A choice or an optional group calls the rest of its sequence after each branch, so a branch with a rest that misses gives way to the next, as in the regex. That brought the access logs in.
- A named group around a literal, as the nagios lines write, compiles, and so do a repeated group of plain steps and a lazy run with no literal after it, tried from its shortest end: 190 of the 200 formats.
- Raising the field limit from 32 to 64, with a 32-slot size kept for the patterns that fit, brought in the two HAProxy HTTP formats for 192.
- A repeated group whose passes start with a byte nothing after it can start with runs its passes straight through, most first and none given back, with a branch picked by its first byte. That brought in RFC 5424's structured data, so `SYSLOG5424BASE` and `SYSLOG5424LINE` compile.

`^%{COMBINEDAPACHELOG}$` at 256 bytes went from 613-733 ns on the steps to 453-463 ns compiled, in two back-to-back pairs. Calling the rest as a function costs SYSLOGLINE about 9% of its compiled hit, against the steps in the same run. Writing each branch inline as a block, to save a call, made it about 10% slower again, and the access log no faster, so branches stay functions.

## Compiled stock formats against PCRE2-JIT

The same bar as above, on `^%{NAME}$` so the compiled code runs (28 Nov 2026, bench host), ns:

| Line | Steps | Compiled | DFA + PCRE2-JIT | PCRE2-JIT alone |
| --- | --- | --- | --- | --- |
| access log, hit | 565 | 326 | 621 | 253 |
| access log, late miss | 185 | 118 | 178 | 3,758 |
| syslog, hit | 276 | 166 | 554 | 148 |
| syslog, late miss | 40 | 37 | 33 | 235 |
| firewall deny, hit | 590 | 491 | 652 | 226 |
| firewall deny, late miss | 143 | 105 | 135 | 31 |

Compiled hits beat the bar on all three, and syslog sits within 12% of PCRE2 with no DFA in front. Three things got it there.

Compiled code first ran on every line, and a stream of misses that fail late paid for it and then the DFA, 725 ns on the access log. It follows the same first-try score as the steps. A lazy field up to a literal took the first occurrence and gave up on any later miss, so every firewall hit fell back to the steps. It tries each occurrence in turn.

That backtracking then cost more than it saved, 1,591 ns a firewall hit, because each failed try checked the line for UTF-8 up to where it stopped. A profile put 63% of the hit there. A failed try records how far it read, and a miss checks that prefix once.

## Quoted strings

The quoted-string field walked its bytes one at a time, looking for the closing quote or a backslash. It asks `memchr2` for the next of the two, which searches 32 bytes a step.

On the tuned build (28 Nov 2026, bench host, three alternating rounds) the field's hit went from 12.6 to 5.4 ns, and an access-log line through grok from 430 to 369 ns at 256 bytes and from 738 to 373 ns at 1 KB. A miss costs 0.5 ns more, 3.2 against 2.7. The key=value parser's quoted values take the same scan, and its bench lines, which hold none, didn't move.

## A run of a character class

Grok's class runs, `NOTSPACE` and the lazy skip all ask one thing: how many bytes at the start of a slice are in a set. The loop tested each byte with a shift into a 128-bit set. `crates/grippo/benches/class_run.rs` asks it three ways by run length, mid-line (28 Nov 2026, bench host, PGO and BOLT, medians of rounds 2 and 3 of 3, widest spread 0.13), ns a call:

| Run, bytes | Shift test | 256-entry table | Vector steps, tuned build | Vector steps, plain x86-64 build |
| --- | --- | --- | --- | --- |
| 1 | 5.8 | 1.2 | 3.1 | 4.0 |
| 3 | 14.6 | 1.9 | 3.2 | 3.9 |
| 8 | 26.0 | 3.8 | 3.1 | 4.0 |
| 16 | 42.1 | 5.4 | 3.1 | 3.9 |
| 32 | 71.8 | 10.1 | 4.1 | 4.9 |
| 64 | 134 | 20.0 | 5.2 | 6.1 |
| 256 | 495 | 80.5 | 11.6 | 12.9 |
| every token of an access-log line | 385 | 71.0 | 57.7 | 67.1 |

- The table is the large win and it is safe code: 5 times the shift test on the line of tokens. Every caller's byte loop reads it now.
- A vector step tests 16 or 32 bytes with two nibble lookups, as aho-corasick's Teddy does. It costs about 3 ns at any length, so it loses to the table on a run of 1 to 3 bytes and wins from 8 up: 7 times at 256.
- On the line of tokens it is 1.23 times the table on the tuned build and 1.07 on a plain build, which finds the CPU's tier at run time.
- Taking a run's first 4 bytes by table first gave the line's gain back (68.2 ns), and 8 was worse than the table (92.0). So a slice of 16 bytes or more goes to the vector steps and a shorter one to the table.
- `WORD` stays on the table alone. Words are a few bytes.

What the crate's own callers gained, by the costs bench before and after (same host and method), ns a call by line length:

| Row | 64 B, before / after | 256 B | 1,024 B |
| --- | --- | --- | --- |
| `NOTSPACE`, a hit | 53.7 / 6.3 | 176 / 11.6 | 664 / 32.9 |
| `WORD`, a hit | 96.6 / 23.1 | 347 / 82.0 | 1,340 / 278 |
| `WINPATH`, a hit | 47.6 / 13.3 | 204 / 21.2 | 834 / 35.3 |
| grok `^[a-z ]+$`, a hit | 79.7 / 25.4 | 232 / 36.6 | 840 / 89.8 |
| grok on an access-log line, a hit | 286 / 290 | 299 / 292 | 320 / 334 |
| `NOTSPACE`, a miss at its first byte | 2.4 / 5.0 | 2.6 / 5.0 | 2.5 / 5.0 |
| `WINPATH`, a miss at its first byte | 2.1 / 2.7 | 2.0 / 2.7 | 2.1 / 2.7 |

- A long run is where it pays: 20 times on 1 KB of `NOTSPACE`, 9 times on a grok class run.
- A grok pattern on an access-log line is where it was, inside that row's spread of up to 8%. Its tokens are short, and class runs were never its cost.
- A `NOTSPACE` that misses at its first byte costs 5.0 ns where it cost 2.4. The vector step runs before the first byte is known to be out.
- `WINPATH` got there another way: `memchr3` finds the end of each segment.

The vector steps are in `crates/grippo/src/sub/kernel/kernel.rs`, one of the eight files in grippo with `unsafe`, all in the kernel module, beside `kernel/base64.rs`, `kernel/float.rs`, `kernel/hex.rs`, `kernel/json.rs`, `kernel/lower.rs`, `kernel/pool.rs` and `kernel/quoted.rs`: the unaligned load, and the call into a function compiled for AVX2 or SSSE3 once the CPU is known to have it. On aarch64 the same steps use NEON, which every CPU there has, with `tbl` for the two lookups and a shift-and-narrow in place of the movemask, as memchr's aarch64 code does. Its tests run under emulation, and no arm64 host has benched it. An x86 CPU with neither tier, and wasm32, take the table.

## Java's `$` and the field validators

`crates/grippo/benches/strmatch.rs` runs a Java-mode gsub beside the same pattern with no Java options and beside the engine it wraps. `crates/grippo/benches/validators.rs` runs a field scan with and without its `validator`. These ran on a busier build host than the rest of this page (2 Dec 2026, default release build), where the same row moved up to 8% between runs. ns a call:

| Row | Before | After |
| --- | --- | --- |
| `(..)(?!$)` to `$1:` on `001122aabbcc`, every Java option on | 2,900 | 2,280 |
| the same, no Java options | 2,270 | 2,330 |
| the same, fancy-regex's own `replace_all` | 2,270 | 2,320 |
| `IPV4` scan of `10.1.2.3` | 15.1 | 16.1 |
| `IPV4` scan, then `validator("IPV4")` | 54.9 | 29.9 |
| `PORT` scan of `8443`, then `validator("PORT")` | 16.9 | 14.6 |

- `java_line_end` was the whole Java cost: the backtracking tier read every `$` through a lookahead for a final line terminator. It builds the pattern a second time without the rewrite and runs that on a line that ends in no terminator, where Java's `$` is the end.
- The validators read each octet or port as a byte loop, where they built a `&str` and parsed it.
- `\d+$` to `X` on `connection 12345` stays within the spread with or without the Java options (114 to 138 ns), against 105 to 123 for the regex crate's own `replace_all`.

`replace_str`, `replacen_str` and `replace_all_str` take a `&str` and give a `Cow<str>`: each piece is cut from the text at a character boundary and the replacement's text is checked once when it's read, so the result needs no `from_utf8`. On `connection 12345` that's 111 ns against 135 for `replace_all` then `from_utf8`.

## Profile-guided builds

[build-optimisation.md](build-optimisation.md#profile-guided-builds-and-bolt) has how a profile-guided build works and what goes in its workload.

`crates/grippo/examples/grok_lines.rs` is a workload and a timer in one: one pattern, a file of lines, a number of passes. We trained it on half of each reference line set and timed it on the other half (28 Nov 2026, bench host, two rounds), ns a line:

| Pattern | Plain | Profile-guided |
| --- | --- | --- |
| `%{COMBINEDAPACHELOG}`, native steps | 731-764 | 569-605 |
| `^%{COMBINEDAPACHELOG}$`, compiled | 587-599 | 526-537 |
| `%{SYSLOGLINE}` | 1,919-1,984 | 1,758-1,785 |
| `%{CISCOFW106023}` | 1,451-1,453 | 1,236-1,239 |
| timestamp, level, message | 208-211 | 150-160 |

8-28% off, most on the step interpreter and least on compiled code, which has its branches in source order. BOLT on top of that wasn't measured.

To do the same on your binary: build with `RUSTFLAGS=-Cprofile-generate=<dir>` (or `cargo pgo build`), feed it a few minutes of real lines, merge with `llvm-profdata merge -o merged.profdata <dir>/*.profraw`, and build again with `-Cprofile-use=merged.profdata`. Stop the instrumented binary so it exits normally, or it writes no profile.

Link a build for BOLT with lld or GNU ld, never mold. BOLT reads the PLT as 16-byte slots and mold's PLT header is 32 bytes, so BOLT decodes the middle of it. We hit it with LLVM 23.1.6 and mold 2.40.4: `BOLT-ERROR: unable to disassemble instruction in PLT section .plt at offset 0x10` on some binaries and nothing on others, by what those bytes happened to be. `-C link-arg=-fuse-ld=lld` on the BOLT build fixes it, and `scripts/bench_optimised.py` passes it.

## JSON: why sonic-rs lost, and why it shouldn't have

Dropped into the NDJSON parser in place of serde_json, sonic-rs came out slower on every build we tried. The table shows sonic-rs time over serde_json time (28 Nov 2026, bench host, 5 alternating rounds, per-round spread under 0.15):

| Lines | Default build | x86-64-v3 + pclmulqdq, fat LTO | Plus PGO and BOLT |
| --- | --- | --- | --- |
| 300 real lines, mean 885 B | 1.16 | 1.07 | 1.18 |
| 2,000 records as one array | 1.27 | 1.20 | 1.34 |
| nested, 256 B | 1.38 | 1.24 | 1.60 |
| flat, 4 KB | 0.95 | 0.83 | 0.75 |

That's at odds with the published results we found, so we ran the published case in the same harness. sonic-rs then won every case, ours included:

| Same 300 lines, tuned build | serde_json | sonic-rs | ratio |
| --- | --- | --- | --- |
| 631 KB document to a value tree | 1,718 us | 298 us | 0.17 |
| a value tree per line | 1,340 us | 252 us | 0.19 |
| top-level walk per line | 400 us | 231 us | 0.58 |
| our walk, nested values parsed again | 870 us | 749 us | 0.86 |

So the loss was the parser around it. A profile of the nested 256 B case put 16.5% in a byte-at-a-time depth check run before the parse, 18% in sonic-rs validating each nested object that the walk then parsed a second time, and twice serde_json's share in malloc and free. So the parser was rebuilt to read each line once (next section).

The rule we took from it: when a well-known library loses, run its published case in our harness on our build before blaming it. If it wins there, the loss is ours to explain.

## JSON, read once

The NDJSON parser walks a record once and writes each field as it reaches it, with no value tree and no second parse of nested text. A serde visitor on sonic-rs did that walk when this table was measured, and grippo's own readers do it now. Against the parser it replaced (serde_json raw values, nested text parsed again), us per pass of 100 lines unless the row says otherwise, both built on the tuned path and again with PGO and BOLT trained on the real lines (28 Nov 2026, bench host, 5 alternating rounds, medians of rounds 2 to 5, widest spread 0.09):

| `cargo bench --bench lines` | old, tuned | new, tuned | old, PGO + BOLT | new, PGO + BOLT | new / old |
| --- | --- | --- | --- | --- | --- |
| 300 real lines, mean 885 B | 1,237 | 321 | 1,069 | 268.5 | 0.25 |
| nested, 4 KB | 132.8 | 60.3 | 117.6 | 56.9 | 0.48 |
| nested, 256 B | 72.9 | 36.7 | 44.7 | 31.5 | 0.70 |
| flat, 4 KB | 84.5 | 41.5 | 87.5 | 39.5 | 0.45 |
| flat, 256 B | 23.8 | 17.0 | 16.3 | 15.4 | 0.94 |
| flat, 64 B | 20.3 | 16.1 | 12.2 | 13.3 | 1.09 |
| 2,000 records as one array | 1,873 | 1,122 | 1,270 | 960 | 0.76 |
| 256 B lines cut short | 29.0 | 83.3 | 18.2 | 67.1 | 3.69 |

The old and new columns come from two runs of the same bench on the same day. The parser as first rebuilt ran in both, and its real-line figure agreed to 0.2% (292.5 and 293.1 us).

Real lines parse 4 times faster, 895 ns a line. Two cases lost. A flat 64-byte line costs 11 ns more on the PGO build, where sonic-rs's fixed cost per record shows. A 192-byte cut line cost 671 ns, 3.7 times what it did, until [the end check](#a-record-cut-short).

The first rebuild scanned past every string a second time to keep its own position, which a profile put at 10.7% of real-line time. A string sonic-rs borrowed from the record has a known length, so the parser now steps by it and checks the closing quote. With that change real lines went from 292.5 to 268.5 us.

This path doesn't need the target CPU flags to keep its lead. It never calls the sonic-rs routine that the AVX2 and PCLMULQDQ module serves, and a prototype of the same walk measured 326 us on a build with no target flags against 311 us tuned.

## A record cut short

A cut line failed late. The walk wrote every field up to the cut and took them back, then sonic-rs checked the whole line's UTF-8 and built its error text. sonic-rs alone takes 5,292 instructions to fail on the bench's cut lines against 3,490 to read the whole ones.

A record whose last byte other than white space isn't `}` gets one scan of its brackets outside strings, `json::brackets`, on the 64-byte classifier `json::depth_within` runs. A root that never closes is `Incomplete` with no walk. A root that closes, a container past the nesting bound, or enough values to pass the name budget goes to the walk, which reports where it breaks or the limit. `crates/grippo/examples/instr_lines.rs` counts the bench's lines through the parser, instructions a line (build host, 7 Dec 2026, 3 repeats, spread under 0.04%):

| Arm | Before | After | Change |
| --- | --- | --- | --- |
| 256 B lines cut short | 13,415 | 458 | -96.6% |
| nested, 256 B | 7,807 | 7,820 | +0.17% |
| nested, 4 KB | 12,547 | 12,560 | +0.10% |
| flat, 64 B | 3,439 | 3,455 | +0.47% |
| flat, 4 KB | 8,416 | 8,431 | +0.17% |
| measures, 180 B | 6,057 | 6,070 | +0.22% |

The check costs 13 to 16 instructions on a line that parses. `depth_within` counts the same on both builds, 303 on a cut line. A walk that fails as malformed runs the bracket scan once more, so a record cut just past a `}`, or with more commas than the early check can rule out, is still `Incomplete` when its root never closes.

## JSON fields from small records

`json::Paths` reads a few named fields from a record, which sonic-rs does with `get`, `get_many`, or a `Value` of the whole record and then a get. `crates/grippo/examples/instr_paths_small.rs` runs all of them on the corpus's JSON records, in instructions an iteration (build host, 12 Dec 2026, pinned core, 2 to 3 repeats, spread under 0.4%). `json-small` is records of 3 to 11 fields (about 270 bytes), `mid` 12 to 18 and `wide` 100 or more. `get4` reads the last four fields that hold a string or a number, `first4` and `last4` the first and last four members, `get1f` and `get1l` the first and last member, and `get0` a key no record has. The sonic rows are the checked calls, because `Paths` checks every value it returns. The unchecked calls are in the example as the floor.

| Set | Pick | sonic get | sonic get_many | sonic Value | Before | String once | Member loop |
| --- | --- | --- | --- | --- | --- | --- | --- |
| small | get4 | 4,702 | 3,667 | 3,214 | 4,608 | 3,196 | 2,261 |
| small | first4 | 5,923 | 3,897 | 3,356 | 4,976 | 3,493 | 2,448 |
| small | last4 | 6,089 | 3,968 | 3,371 | 5,008 | 3,529 | 2,480 |
| small | get1f | 920 | 1,413 | 2,764 | 2,222 | 1,144 | 893 |
| small | get1l | 2,297 | 3,318 | 2,900 | 2,302 | 2,218 | 1,762 |
| small | get0 | 4,572 | 3,144 | 2,838 | 1,889 | 1,890 | 1,553 |
| mid | get4 | 5,422 | 6,030 | 6,983 | 4,043 | 2,907 | 2,475 |
| mid | first4 | 7,852 | 5,137 | 7,245 | 3,875 | 3,151 | 2,338 |
| mid | last4 | 19,894 | 9,012 | 7,853 | 5,524 | 4,921 | 3,888 |
| mid | get1f | 767 | 1,282 | 6,677 | 1,044 | 736 | 639 |
| mid | get1l | 6,472 | 8,358 | 6,936 | 3,559 | 3,396 | 3,096 |
| mid | get0 | 10,258 | 8,190 | 6,880 | 3,135 | 3,136 | 3,011 |
| wide | get4 | 28,116 | 12,759 | 62,848 | 8,010 | 7,884 | 6,776 |
| wide | first4 | 39,306 | 39,683 | 59,738 | 9,228 | 7,689 | 6,807 |
| wide | last4 | 66,953 | 52,009 | 62,913 | 16,748 | 15,206 | 13,264 |
| wide | get1f | 38,889 | 39,430 | 59,667 | 8,959 | 7,479 | 6,648 |
| wide | get1l | 45,894 | 51,912 | 60,545 | 15,734 | 14,283 | 12,356 |
| wide | get0 | 69,949 | 51,747 | 60,564 | 13,230 | 13,231 | 12,101 |

Every row is at or under the best checked sonic-rs row. Small `get1f` is 893 against `get`'s 920, small `get4` 2,261 against 3,214 for the `Value` row, and the wide rows are 2 to 6 times under.

Two changes got there. A found string was scanned for its end, again for its escapes and control bytes, and again for its UTF-8. It is now scanned once and the walk keeps the answer, and `quoted::text` turns bytes that are all ASCII into a `&str` with no UTF-8 check. That took small `get4` from 4,608 to 3,196 instructions (-30.6%).

The member loop came next. A node with up to 8 plain keys is matched on the record's quoted bytes, closing quote first, so a key of another length is turned away in one compare. A byte table ends numbers and literals. The string scan says whether every escape is a plain one, so a found string is checked again only when it holds another kind. Small `get4` went on to 2,261 (-29.3%) and small `get1f` from 1,144 to 893 (-21.9%). Inlining the string scan into the walk and `get` into its caller, with the ASCII test 32 bytes a step, took a further 6.6% off small `get4` and 7.2% off small `get1f`.

The same code serves the keyed record reader, so the JSON filter arms of the W1 to W7 suite fall 2.1% to 17.8% against the build before both changes. Of the 78 arms the worst rise is 0.19% (`compile::compile_routing`, spread 0.04%).

## JSON fields below the top level

Below the top level `nest` reads a member of a member (up to three keys deep), `idx` the first element of an array up to three keys down, and `mask` the first and third of three elements of such an array, with the middle slot unwanted so the array walk skips a child between two it reads. They run on `json-deep`, records of any size from every JSON corpus, up to 128 a pick. The corpus holds 128 or more records with a nested member, 128 or more with an array and 22 with an array of three elements or more, so `mask` runs on 22. The walk of a masked array used to collect the children it reads into a `Vec` for every array. It skips an unwanted child as it goes, which took 0.27% off a `mask` over 8 wide records and builds no `Vec`.

Instructions a record (build host, 13 Dec 2026, 2 repeats, spread under 0.1%):

| Pick | Records | sonic get | sonic get_many | sonic Value | `Paths` |
| --- | --- | --- | --- | --- | --- |
| nest | 128 | 1,261 | 2,254 | 7,986 | 1,195 |
| idx | 128 | 5,900 | 7,856 | 12,913 | 2,994 |
| mask | 22 | 26,476 | 21,060 | 34,679 | 6,492 |

`Paths` is 5% under the best checked sonic-rs row on `nest`, 49% under on `idx` and 69% under on `mask`.

Bad strings are in the same tables as good ones. A control byte, a bad escape, a lone surrogate and a byte that isn't UTF-8 are put at each place of strings from 0 to 300 bytes in `paths/tests.rs`, and `Paths` must say `Malformed` where `serde_json` refuses the string. The plain-escape scan is held to a byte loop on every byte value at every place of a string, and a table adds `\u` with a surrogate digit, a bad escape and a string cut inside an escape.

A reader that asks one record for many paths builds a `Reads` once and a `Stage` for each record. The figures below are for those reads on raw JSON and sonic-rs.

A stage reads the whole set with its first ask only where the source reads it in one pass (`Record::ONE_PASS`) and sets `Record::EAGER_MIN`. Raw JSON doesn't set it: asked for 1 of 2 to 512 paths, a pass costs 1.4 to 2,700 times a stage's own lookup, and asked for every path it takes from 32 percent less to 12 percent more.

`Stage::at_alone(slot)` finds one slot with no one-pass read of the set. Raw JSON reads it through the set's compiled form: each root key's finder is built once with the set, and a path whose first member is the root key's starts its lookup inside that member's object. A path below a scalar is named by a one-path set the compiled form builds once and keeps. That costs 7,712 instructions on a record of 15 fields where a bare `find` takes 13,999.

The compiled path reader passes over a bad escape, a control character or stray punctuation in a value no path reads, and sonic-rs refuses most of it. So on sonic-rs the one-pass read stands only when `find` of the path whose value ends last gives the same value, and each path is found alone when it doesn't. One pass beats a lookup of each only for 8 paths or more in 1,024 to 4,095 bytes, so any other set is read with a lookup each.

A shortcut only accepts: the lone read and the batch return a value they have shown whole, the lone read names a miss only once it has read the record to its end, and anything else goes to `find`. A fault sonic-rs meets is `Malformed`, and the compiled reader names a miss only after a clean lookup, so bad bytes never read as a missing field. sonic-rs skips the digits of a `\u` escape unread, so `find` checks the bytes before the value it found, and the bytes it read on a miss. It reads past a stray comma, as in `{,"k":1}`, and only `Json::is_valid` sees it. A value's own text is checked when it is read, so `find` of a string with a bad escape is `Ok`.

From `instr_find_agree` on 6 Dec 2026: a hit costs 5,331 instructions on 15 fields and 45,198 on over 100. A miss on a key only a nested object holds costs 22,464 against 27,866 and 83,684 against 134,258. A path below a scalar costs 15,352 against 7,941, since a one-path set is built to name it. A one-pass read of 3 root keys costs 6,276 to 34,014 instructions from under 256 to over 8,192 bytes, against 7,427 to 35,173 for a `find` each.

## JSON keys against a prefilter

`KeyIndex::read` indexes every top-level member and checks every key. A record edit on `_` keys can run two `memmem` passes first, one for a key that opens with `_` and one for a `\u` that could spell one, and read the index only when either hits. `instr_paths_small` counts both in instructions a record (quiet bench host, pinned core, 3 repeats, spread under 0.1%). `json-wide` is one 7,740-byte record of 185 members, and the other sets are as in [JSON fields from small records](#json-fields-from-small-records).

| Set | Read before | Read now | memmem passes | sonic-rs skip |
| --- | ---: | ---: | ---: | ---: |
| small | 1,685 | 1,422 | 568 | 3,396 |
| mid | 2,960 | 2,423 | 712 | 5,729 |
| wide | 62,336 | 36,886 | 4,820 | 46,521 |
| escaped | 1,584 | 1,264 | 557 | 2,344 |

The read lost to the sonic-rs skip on the wide record and is 21% under it now. It takes 2.5, 3.4, 7.7 and 2.3 times the passes, which build nothing and check nothing. A miss through `Members::first` adds 3,806 instructions to the wide read (21 a member), as it did before.

Elapsed time on the same host, pinned, 5 repeats: the wide read 4,418 ns to 2,994 ns (-32.2%), escaped -11.2%, mid and small -3.2% and -2.3% inside a 2% to 4.5% spread. A sonic-rs skip, which the change does not touch, moved -6.7% between the two builds. The `json_keys` rows of the criterion bench `json_paths` show `flat_small` `strip_one` 11.6 to 10.7 us and `set_one` 11.2 to 10.8 us, and every other row, serde_json included, sits inside the gap between two readings of one build, which reaches 14%.

About 200 instructions a member are left, half of them in the member loop (Callgrind, for diagnosis only). A block mask of the record's quotes, read 64 bytes a step as `close` reads a container, would replace the scan call each key and string takes.

## XML, read once

The `xml` parser walks a document's events once and writes each field as it reaches it. The other way to get fields from XML was `xml::to_json` and then the JSON parser over those bytes, which builds a tree and copies every value. Event documents made the same way every run, us per pass of 100, built with PGO and BOLT trained on the bench (28 Nov 2026, bench host, 3 runs, medians of runs 2 and 3, widest spread 0.13, `cargo bench --bench xml_walk`):

| Document | `to_json`, then the JSON parser | `xml` parser | quick-xml's events alone |
| --- | --- | --- | --- |
| 500 B | 651 | 120 | 92 |
| 1 KB | 1,293 | 233 | 187 |
| 4 KB | 5,041 | 918 | 769 |

The parser costs about 2.3 us for a 1 KB document, 5.5 times less than the path through JSON, and reads about 445 MB a second. The last column only counts the bytes of each event, so it is the least any parser on quick-xml could cost. Naming, the element stack and the checks add 20 to 30% to it.

The `to_json` arm writes three `_xml` fields a record that the parser doesn't.

### XML readers compared

Seven XML crates and a memchr scanner of ours, each counting every document's elements, attributes and text bytes. Element and attribute counts agree across all of them. us per pass, PGO and BOLT, pinned to one core (30 Nov 2026, bench host, 3 runs, medians of runs 2 and 3, widest spread 5.5%). The bench sits outside the repo, because it pulls in all seven crates.

| Reader | 500 B | 1 KB | 4 KB | 42 real event documents |
| --- | --- | --- | --- | --- |
| memchr scanner | 36.4 | 82.1 | 339.1 | 24.6 |
| quick-xml 0.42.0 events | 96.0 | 187.0 | 740.2 | 58.7 |
| xmlparser 0.13.6 | 98.3 | 210.7 | 869.2 | 65.1 |
| grippo `xml` parser, fields written | 129.6 | 252.0 | 982.6 | 77.8 |
| simdxml 0.2.1 | 139.2 | 224.2 | 642.9 | 79.5 |
| roxmltree 0.21.2 | 178.8 | 355.0 | 1,419.1 | 102.4 |
| xmloxide 0.6.0 | 427.4 | 935.4 | 3,738.9 | 250.8 |
| rxml 0.14.0 | 753.6 | 1,589.9 | 6,811.9 | 473.5 |
| xml-rs (crate `xml` 1.4.0) | 866.1 | 1,617.2 | 6,156.1 | 534.2 |

The scanner is 2.2 to 2.6 times as fast as quick-xml at every size. It's a floor: it checks no UTF-8, decodes no entities and compares no names. A path reader that skips what it doesn't want can get close to it, so `xml::Paths` is built on a scanner of our own, the way `json::Paths` is. simdxml passes quick-xml only at 4 KB, where its index pays for itself. quick-xml stays under the full parser.

## Three paths from an XML document

`xml::Paths` reads three fields and stops: `EventID`, `Provider@Name` and the first `Data` by its `Name` near the start, or `Computer`, `TimeCreated@SystemTime` and the last `Data` at the end. Each slot is checked and decoded. Same event documents, us per pass of 100, PGO and BOLT, pinned to one core (30 Nov 2026, bench host, 3 runs, medians of runs 2 and 3, widest spread 7.2%, `cargo bench --bench xml_paths --features xml,format-xml`):

| Document | Three paths, early | Three paths, last at the end | `xml` parser | quick-xml's events alone |
| --- | --- | --- | --- | --- |
| 500 B | 55.4 | 90.8 | 129.0 | 106.1 |
| 1 KB | 53.7 | 159.5 | 255.9 | 207.0 |
| 4 KB | 53.9 | 604.8 | 1,018.4 | 834.7 |

An early read costs the same at every size, because the walk stops once it has its three. A read that has to reach the end still takes 28% less time than quick-xml's bare events (605 against 835 us at 4 KB), because the subtrees no path wants are skipped by depth with no names, attributes or text read.

## CEL filters

A filter runs whole, field reads included, three ways: grippo's lowered checks, cel 0.16.1's interpreter on a context built from the record's roots, and a sonic-rs path read plus a string compare, the fast path a caller writes by hand for one `==`. A small record is about 200 B, and `large_late` puts 60 filler fields ahead of `event`. ns a record, PGO and BOLT, pinned to one core (6 Dec 2026, grippo at ad2caadf, bench host, 3 runs, medians of runs 2 and 3, `cargo bench --bench expr --features expr`):

| Filter | Record | Lowered | Interpreter | Hand-written `==` |
| --- | --- | --- | --- | --- |
| `event.dns.type == "query"` | small, hit | 128 | 19,095 | 107 |
| | small, miss | 116 | 18,374 | 98 |
| | large, late | 1,044 | 18,654 | 920 |
| `a == "x" && b == "y"` | small, hit | 239 | 19,261 | |
| `event.system.event_id == 5158` | small, hit | 176 | 17,197 | |
| `has(event.dns)` | small, hit | 265 | 17,496 | |
| four forms: `==`, `startsWith`, `contains`, `>` | small, hit | 398 | 19,280 | |
| | large, late | 1,387 | 20,636 | |

That interpreter column builds the cel context's standard library for every record. Built once, as the cel crate's README builds it, the interpreter takes 190 to 2,050 ns a record and the lowered filter is 2.5 to 24.5 times as fast (21 Dec 2026, bench host, `instr_one` and `instr_set`, 2.1 to 17.4 times fewer instructions, and 1.1 on a record cut off partway). In the table above, on the large record they run 15 to 18 times as fast, because finding `event` past 60 fields costs the same whichever runs the compare. In time a lowered `==` costs 1.1 to 1.2 times the hand-written one. Against the 30 Nov table on cel 0.14.5, the interpreter rows cost 1.7 to 2.0 times as much and the lowered rows 2 to 38% less.

986 filters as one `ProgramSet` answer in 623 to 647 ns a record. Run one by one they take 67 to 73 us when the match comes last or never, and 70 ns when the first filter matches.

Raw JSON is now read in one pass for every path a filter reads, and a root key absent from the record's bytes is ruled out with no read. Two unpinned runs on a shared host, each against main in the same session (1 Dec 2026, indicative only, ns a record): the four-form filter on the large record went from 3,587-3,633 to 2,557-2,596, a `has()` or `==` on a root the 176-byte record lacks from 1,025 to 72, five `has()` rules run in turn until the third matches from 2,355 to 444-473, and the same five as a set from 4,370-4,439 to 872-894. The root-key scan costs a hit: a single `==` went from 248 to 307-320 on the small record and from 1,548-1,593 to 1,687-1,694 on the large one, and the 986-row set from 1,108-1,160 to 1,338. The table above is a pinned run after the change.

Reading fields through the `record` trait costs nothing this bench can see. Against the same filters read straight from JSON, the lowered rows moved by a median of +2%, and the interpreter rows, whose code didn't change, moved by a median of -2.6% between the same two builds.

On a transport filter's 195-byte record, with PGO and BOLT builds pinned to one core of the bench host, medians of rounds 2 to 5 of 5 alternating (1 Dec 2026, per-round spread under 1.11), a raw JSON root scan against a lookup:

| Filter, record | Lookup [ns] | Root scan [ns] |
| --- | ---: | ---: |
| `has(_table)`, first key | 45.4 | 28.9 |
| `status == "poison"`, second key, 48 B | 80.4 | 50.3 |
| The third of five `has()` rules to hold | 97.3 | 74.8 |
| `has(status)`, absent | 25.6 | 22.6 |
| `host == "h1"` after 60 strings, 2.6 KB | 1,024 | 997 |

`cargo bench --bench expr --all-features -- expr_tier1` runs them. The lookup wins past 256 bytes because sonic-rs's SIMD skip costs less than the scan.

`Options::with_whole_record(true)` costs 13,981 instructions on a record of 15 fields, where a read of one key is 4,928 (2.8x).

## First match and one `==`, in instructions

One lowered `==` on a string costs 1.34 times the hand-written sonic-rs read and compare: 1,134 instructions against 849 on a 64-byte record, down from 1,458 (`eq/lowered` and `eq/hand` below).

The 986 rows above on three 55 to 64 byte records, in instructions a record, cycles in brackets (`scripts/bench_optimised.py instr_set --instructions --side --features expr`, build host, 11 Dec 2026, 20,000 iterations, 3 repeats, instruction spread at most 3.7%):

| Record | `matching` | `first` | Hand-written: two sonic-rs reads, two `HashMap` lookups |
| --- | --- | --- | --- |
| row 0 matches | 2,258 (983) | 1,963 (925) | 2,413 (1,012) |
| the last row matches | 2,325 (989) | 2,260 (1,050) | 2,583 (1,089) |
| no row matches | 2,217 (910) | 2,136 (937) | 2,685 (1,045) |

The set now beats the hand-written loop: `matching` takes 0.90 to 0.94 times its instructions and `first` 0.80 to 0.87 times. On 6 Dec `matching` took 4,524 to 4,848 and lost by 1.7 to 1.9 times. The CEL changes in #74 to #80 closed the gap. Cycles vary by up to 53% over the repeats on this host, so read them as a rough guide. `first` reads raw JSON in the one pass `matching` reads, so it gives the same row on a broken record.

## The CEL fallback

`instr_cel_parse` compiles the 2,609 lines once an iteration (build host, 11 Dec 2026):

| Build | Instructions | Against ANTLR [%] |
| --- | ---: | ---: |
| ANTLR only | 516,655,125 | - |
| default | 106,964,363 | -79.3 |
| `expr-cel-pratt` | 87,885,239 | -83.0 |
| `cel::Program::compile` | 493,361,304 | -4.5 |

With `expr-cel` on, the expr arms of the instruction workloads moved by +0.61% (W2 `conditions`), +0.18% (W2 `all`), -0.18% (W3 `has`) and +0.06% (W4 `filters`) against main, inside the 2% gate (build host, 4 Dec 2026).

`cargo bench --bench expr --features expr-cel -- expr_fallback` runs four filters `expr` refuses over the records the `expr` group uses. The `interp` arm models a consumer that runs an interpreter on every record: a fresh standard context a record, each root it names parsed and converted whole. Medians on the build host while it was shared with other builds (4 Dec 2026), so read them to the nearest microsecond:

| Filter | Small hit [us] | Small miss [us] | Large, late keys [us] | Interpreter a record [us] |
| --- | ---: | ---: | ---: | --- |
| `event.network.bytes < event.system.event_id` | 1.1 | 1.3 | 3.1 | 46 to 55 |
| `[event.dns.type, host].exists(t, t == "query")` | 2.6 | 2.7 | 5.0 | 43 to 65 |
| `event.network.bytes * 2 > 1000` | 0.8 | 0.8 | 2.6 | 37 to 58 |
| `event.dns.type == "query" ? event.network.bytes > 100 : host == "h2"` | 1.5 | 1.8 | 4.1 | 45 to 53 |

Binding each path's value, read in one pass, is 1.6 to 3.5 times faster on every cell than binding each root as a map of the keys the text selects, which took 2.3 to 8.6 us in back-to-back runs.

cel's parser takes up to 170 KiB of stack a bracket level in a debug build and under 11 KiB in a release one. The deepest text cel accepts, 95 levels, takes up to about 640 KiB of stack in a release build on x86_64. A release binary that compiles one filter from its arguments grows from 1,744,044 to 3,112,441 bytes with `expr-cel` on.

A list, map, call, macro or index 100,000 deep is rejected on a 2 MiB thread in a test build.

## A set with several regexes

A `StrMatcherSet` read a line once for its words and once more for each regex, though the same patterns joined into one regex read it once. A set with two or more regexes now holds one engine over every pattern it can join, words included, and asks any other on its own. `is_match` and `find` then read the line once. `find_iter` does too, and only a line with a match pays for more.

Web access log lines, 50 from a server we ran and 70 LogTriage samples that are made up, in instructions a line (`instr_strmatch_set`, bench host, 26 Dec 2026, before is 0.5.10). In the `agents` sets every regex starts with a literal, as `curl/[78]\.\d+` does. In the `open` sets some start with a class, as `\w+\.php\?\w+=` does. `wide-1000` is 1,000 words and four regexes. Joined is one `regex::bytes::Regex` of the patterns with `|` between them:

| Set, lines | `is_match` before | now | joined | `find` before | now | joined | `find_iter` before | now | joined |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `agents-2`, hit | 810 | 737 | 763 | 1,508 | 1,219 | 1,204 | 2,361 | 1,945 | 927 |
| `agents-2`, miss | 915 | 646 | 682 | 997 | 680 | 704 | 1,568 | 786 | 724 |
| `agents-5`, hit | 913 | 726 | 749 | 1,998 | 1,181 | 1,162 | 3,227 | 2,571 | 1,111 |
| `agents-5`, miss | 1,868 | 690 | 726 | 1,978 | 724 | 748 | 2,802 | 829 | 768 |
| `agents-20`, hit | 996 | 851 | 875 | 2,083 | 1,305 | 1,286 | 3,330 | 2,842 | 1,237 |
| `agents-20`, miss | 1,932 | 774 | 810 | 2,042 | 808 | 832 | 2,872 | 913 | 852 |
| `agents-100`, hit | 3,133 | 1,009 | 1,032 | 10,326 | 1,480 | 1,462 | 15,339 | 5,688 | 1,655 |
| `agents-100`, miss | 15,671 | 3,025 | 3,061 | 16,293 | 3,066 | 3,090 | 20,536 | 3,171 | 3,110 |
| `open-5`, hit | 1,234 | 841 | 863 | 2,932 | 1,317 | 1,290 | 4,776 | 4,278 | 1,834 |
| `open-5`, miss | 2,171 | 1,935 | 1,971 | 2,270 | 1,976 | 2,000 | 3,444 | 2,082 | 2,021 |
| `open-20`, hit | 2,145 | 889 | 913 | 4,494 | 1,573 | 1,536 | 7,165 | 5,202 | 2,033 |
| `open-20`, miss | 4,371 | 2,223 | 2,259 | 4,531 | 2,265 | 2,289 | 6,508 | 2,370 | 2,309 |
| `open-100`, hit | 3,345 | 900 | 923 | 14,528 | 1,522 | 1,492 | 21,877 | 6,642 | 1,943 |
| `open-100`, miss | 21,741 | 3,105 | 3,141 | 22,542 | 3,146 | 3,170 | 28,943 | 3,249 | 3,190 |
| `wide-1000`, hit | 2,382 | 784 | 813 | 3,440 | 1,273 | 1,251 | 4,564 | 2,986 | 983 |
| `wide-1000`, miss | 3,342 | 699 | 735 | 3,452 | 733 | 758 | 4,276 | 838 | 778 |

- A set finds every regex that matches. The joined `find_iter` leaves out a match that overlaps an earlier one, so it has less to find.
- `RegexSet::is_match` takes 2.2 times the set's instructions on `agents-100` and 4.9 to 12.6 times on `wide-1000`. It is within 8% of the set on the rest.
- With more than eight regexes `find_iter` asks which patterns match before it runs any.
- The engine is a pair of lazy DFAs with no fallback of its own. Where it gives up, as at a Unicode `\b` on a line with a character past ASCII, the set asks its patterns one by one as before.
- `meta::Regex` over the same patterns was as fast. Its `PikeVM` keeps two offsets a pattern for every state, which came to 950 MB on `wide-1000`.

The engine is built beside the patterns' own matchers, so a set costs 1.4 to 2.2 times as much to build:

| Set | Before | Now | Joined |
| --- | ---: | ---: | ---: |
| `agents-2` | 0.57M | 0.89M | 0.87M |
| `agents-5` | 0.84M | 1.22M | 1.17M |
| `agents-20` | 1.07M | 1.73M | 1.60M |
| `agents-100` | 11.58M | 16.60M | 12.19M |
| `open-5` | 6.89M | 11.89M | 9.56M |
| `open-20` | 8.26M | 13.53M | 10.84M |
| `open-100` | 27.53M | 46.36M | 37.32M |
| `wide-1000` | 23.39M | 52.39M | 28.83M |

A set built and used on one line costs 1.4 to 2.2 times what it did, so build it once and keep it. `find` pays the longer build back in 300 to 1,100 lines on the `agents` sets, 970 to 17,000 on the `open` ones and 13,400 at most on `wide-1000`.

After the lines were read on 22 Dec 2026, `agents-20` held 199 KB against 345 KB before and 149 KB joined. `agents-100` held 3,266 KB against 2,304 KB and 1,085 KB, and `wide-1000` 1,513 KB against 421 KB and 1,163 KB.

## A literal set in any order

aho-corasick's Teddy puts each pattern in a bucket by the order it was added, so the order a caller writes `a|b|c` in decided how many false candidates a scan raised. grippo picks the order instead, once a set has searched enough bytes to pay for the plan: a greedy order after 32 KiB and two passes of moves and swaps after 1 MiB. Until then it searches in the caller's order. A search asked to cover a threshold plans first, unless its match lies in the first 4 KiB. Patterns that can match at one start keep their order, so matches don't change.

Words from a web firewall log (miss) and from an sshd log (hit), searched in the first lines of the sshd log, in instructions an iteration over six orders: given, reversed, sorted and three fixed shuffles. Each row searches 2 MiB first, so it reads the two-pass order (`scripts/bench_optimised.py instr_strmatch --instructions --base`, build host, 12 Dec 2026, 20,000 iterations, 3 repeats, spread at most 0.01%):

| Set | Before | After | regex crate |
| --- | --- | --- | --- |
| 17 words, miss | 8,316-17,562 | 7,743 | 8,434-17,693 |
| 17 words, hit | 91,460-103,020 | 98,321 | 205,211-216,781 |
| 32 words, miss | 26,831-44,421 | 10,969 | 20,666-40,034 |
| 32 words, hit | 169,048-196,979 | 163,294-163,945 | 310,329-338,156 |
| 64 words, miss | 74,955-93,112 | 19,262 | 74,797-127,430 |
| 64 words, hit | 254,806-292,765 | 208,993-210,618 | 418,739-476,448 |
| 32 words, miss, 4 KB of an nginx log | 34,974 | 27,430 | 56,918 |
| 64 words, miss, 4 KB of an nginx log | 53,150 | 32,942 | 80,134 |
| 64 words, `StrMatcherSet` | 80,109-82,050 | 19,323 | 107,794-127,430 |
| 8 words without case, miss | 44,542 | 6,099 | 44,616 |

- A miss costs the same in every order and a hit varies by under 1%.
- The 17-word hit costs 7.5% more than its best order did and 4.6% less than its worst.
- The 17-word miss on the nginx log rose 2.5%, to 8,631, and still takes half regex's instructions.
- Checking whether a set has planned costs 4-5 instructions a single `find` and 0.9-1.4% of a hit row.

Against what a developer would otherwise call on the same words: `regex::Regex::new` on the alternation, and `AhoCorasick` at its defaults and built leftmost-first, the kind grippo matches. The cold job builds, then searches 256 KiB of sshd heads once. In instructions (perf stat, 2,000 iterations less none, pinned, build host, 12 Dec 2026):

| Words | Build: grippo | regex | aho-corasick | leftmost-first | Cold job: grippo | regex | aho-corasick | leftmost-first |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 17 | 254K | 962K | 486K | 525K | 659K | 1.68M | 4.37M | 1.21M |
| 32 | 492K | 1.69M | 892K | 955K | 1.91M | 4.26M | 4.78M | 3.58M |
| 64 | 909K | 3.04M | 1.75M | 1.79M | 3.43M | 11.16M | 5.63M | 6.69M |
| 256 | 4.49M | 7.06M | 1.60M | 1.59M | | | | |

- The build costs 2.6-4.6% more than with no planner, which built 17, 32 and 64 words in 243K, 472K and 886K. The plan itself costs 0.54M greedy and 3.1M with two passes at 64 words.
- aho-corasick's default scan beat this Teddy on the hit rows, 119,511 against 164,973 instructions at 32 words. It reports matches by the standard kind, not leftmost-first. Built leftmost-first it takes 232,937. [A dense literal set](#a-dense-literal-set) takes the hit rows under it.
- At 256 words aho-corasick builds in a third of grippo's instructions. regex-syntax's parse of the alternation alone takes 2.54M. 256 words skip the planner, since Teddy takes 64 patterns at most.

## A dense literal set

Teddy skips text between matches, but where matches sit a few bytes apart each search pays its start-up and its false candidates for a short skip. An iterator over a set whose Teddy holds more than 16 patterns walks aho-corasick's DFA instead, a byte at a time with no prefilter, while matches come dense. A folded literal counts once for each case of its first 3 or 4 bytes, so `and |or ` without case is 12 Teddy patterns. A Teddy of 8 or fewer has a bucket a pattern and raises no false candidates: 8 sshd words take 46,150 instructions on Teddy and 61,802 walked. From 9 to 16 patterns the walk lost on whole text, 12 sshd words taking 82,253 against Teddy's 75,879, so those sets stay on Teddy. A set whose DFA would pass 1 MiB stays on Teddy. Single `find` and `is_match` calls stay on Teddy.

- The fill: a match starting `g` bytes into its Teddy search, with `g` under 16, adds `16 - g`, and a match further in empties it. The iterator walks once the fill reaches 24, about 2 or 3 close matches in a row.
- The hand-back: the walk hands back at the first byte in the DFA's start state past a deadline, 4 bytes after the last match, plus 4 for each match found, up to 32. The start state holds no part of a literal, so Teddy resumes there and finds what the walk would.
- A walk that finds nothing doubles the fill the iterator needs, so sparse text stops walking.
- The DFA is built once the dense bytes the scan's iterators have searched would have repaid it ([Building on demand](#building-on-demand)), so a one-off dense search stays on Teddy and never builds it.
- The walk runs out of line, one call a dense run, so a scan that never walks keeps the Teddy loop it had.

Base beta before the walk, in instructions an iteration (`scripts/bench_optimised.py instr_strmatch --instructions`, both builds and aho-corasick on the bench host, 12 Dec 2026, 20,000 iterations and 2,000 for the cold jobs, 3 repeats, spread at most 0.01%):

| Row | Before | After | aho-corasick default |
| --- | --- | --- | --- |
| 17 words, hit | 99,685 | 92,202 | 108,451 |
| 32 words, hit | 164,974 | 79,851 | 119,511 |
| 64 words, hit | 210,777 | 81,630 | 123,151 |
| 17 words, hit, a line at a time | 110,264 | 89,162 | 104,131 |
| 32 words, hit, a line at a time | 171,320 | 95,441 | 113,332 |
| 64 words, hit, a line at a time | 210,854 | 98,972 | 116,362 |
| 32 words, 3 that hit about twice a line | 34,470 | 33,762 | 71,071 |
| 32 words, 4 that hit in a run a line | 68,749 | 61,690 | 82,411 |
| 32 words, 2 that hit side by side | 37,058 | 36,649 | 71,071 |
| 32 words, hit, 256 KiB with every match in the first 4 KiB | 723,031 | 638,188 | |
| 8 words without case, hit | 119,833 | 103,035 | |

- Every other strmatch row moves under 2%, misses included: 32 words missing a line at a time pays 144 instructions, +0.59%.
- A cold job builds the set and searches once. The sshd head moves +0.7% to +1.3% and never builds the DFA. 64 KiB of it builds the DFA part way through ([Building on demand](#building-on-demand)).
- A `for` loop takes each match from `next`, a call into the walk a match: 32 words, hit takes 127,107, down 34%.
- The DFA alone builds in 453K, 730K and 1.71M instructions for 17, 32 and 64 words.

## Building on demand

Three engines wait to build, each priced as the table below sets out. A cold job builds the set and searches once. Against aho-corasick at its defaults, sshd heads, in instructions (the `instr_strmatch` rows of `scripts/speed_gate.py`, bench host, 17 Dec 2026, revision 937ba5777). The two PCRE rows are the 0.5.11 release run's ([every row](data/release-speed.tsv)), against the regex crate on its default features:

| Cold job | grippo | aho-corasick |
| --- | --- | --- |
| 17 words, 64 KiB | 2.01M | 2.20M |
| 17 words, 256 KiB | 7.30M | 7.40M |
| 32 words, 16 KiB | 0.97M | 1.25M |
| 32 words, 64 KiB | 2.22M | 2.68M |
| 64 words, 64 KiB | 3.40M | 3.80M |
| 256 words, one line | 1.52M | 1.57M |
| PCRE kv regex, one firewall line | 345K | regex crate: 442K |
| PCRE list regex, one line | 280K | regex crate: 278K |

- Built up front, 32 words at 64 KiB took 3.41M, 256 words 3.65M, the kv regex 2.50M and the list 1.02M.
- 17 words at 64 KiB takes 8.5% fewer instructions than aho-corasick. The PCRE kv regex takes 21.9% fewer than the regex crate and the list regex 0.7% more.
- A plain word list skips regex-syntax's parse.
- Counting from a sixteenth of the build rather than an eighth moved no cold row more than 3.6%.

The prices, fitted to the sshd words and the PCRE kv regex:

| Engine | Starts on | Build priced at | Saves |
| --- | --- | --- | --- |
| The walk of a dense literal set | Teddy | 4,400 instructions a literal byte, plus 40K | 10 a dense byte at 17 patterns, 33 at 32, 51 at 64 |
| More than 64 literals | aho-corasick's noncontiguous NFA | 4 a byte of the NFA's heap | 2 a byte searched |
| A regex meta would give a dense DFA | meta's lazy DFA | 55,000 an NFA state, plus 100K | 9 a byte searched |

A dense build that holds no more heap than the lazy regex is never bought.

## The driver

`ParsePlan` runs a chain: it picks each hop's parser, hands bodies and values on, and keeps fields in order. Its cost on top of the parsers, ns a record, built with PGO and BOLT trained on the bench (28 Nov 2026, bench host, 3 alternating rounds, medians of rounds 2 and 3, widest spread 0.10, `cargo bench --bench driver`):

| Record | Parsers called bare | Named chain | `auto` | `auto*` |
| --- | --- | --- | --- | --- |
| syslog, text message | 54 | `syslog` 85 | `syslog > auto` 116, `auto` 108 | 239 |
| syslog, JSON message | 360 | `syslog > ndjson` 417 | `syslog > auto` 466 | 857 |
| JSON with a CEF event in one of twelve values | 364 | `ndjson > field("event"):cef` 521, `ndjson > each:cef` 639 | - | 827 |
| syslog, CEF, LEEF and GELF, the four in turn | 364 | - | `auto` 655 | 1,177 |
| 1 KB of text nothing claims | - | - | 28 | 28 |

- A named hop adds about 30 ns to its parser, and a second hop about 25 more.
- `auto` adds one signature pass over its input: 25 to 30 ns on a syslog line, about 50 on a 240-byte JSON message, where one format's two keys are searched for through the whole body.
- `auto*` looks at every value a parser writes, about 13 ns each on a syslog line, which writes ten. Name the parsers on a hot path, and keep `auto*` for nesting you don't know.

Against the layered driver this replaced, run as a pair at the swap, so the chain column is that day's build and sits a few ns off the table above. That driver took a parser's hint about its body and remembered each source's last format:

| Case, ns | layered | chain |
| --- | --- | --- |
| steady syslog, detected | 119 | `auto` 107 |
| four formats in turn, detected | 956, or 1,153 with nothing remembered | `auto` 673 |
| syslog then JSON, named | 387 | 416 |
| syslog then JSON, detected | 399 | `syslog > auto` 484 |
| a JSON value parsed as CEF | 653 | 519 |
| 1 KB of text nothing claims | 99.8 | 33.1 |

Detection of a JSON message under syslog costs 85 ns more than it did. The old driver skipped the scan on the syslog parser's hint, which is also why it read a GELF message there as plain JSON. A record now parses the same way whatever came before it, so a stream that changes format every line no longer pays for a wrong guess.

The first build of the chain driver had that case at 769 ns. A signature anchored on `{` that then searched for two keys sent the whole body through the literal automaton, about 1.2 ns a byte. A set now searches for each literal on its own, with SIMD, when the signatures still possible hold 8 literals or fewer. That took the case to 484 ns and a 1 KB line nothing claims from 103 to 33.

`auto*` then cost about 45 ns a value, because every value a parser wrote was kept and scanned. It now keeps a value only when a signature could fire on it: one anchored on its first byte, or any once it is long enough. As a pair with the build before:

| `auto*`, ns | before | after |
| --- | --- | --- |
| syslog, text message | 533 | 239 |
| syslog, JSON message | 1,398 | 857 |
| JSON with a CEF event in one of twelve values | 1,411 | 827 |
| the four formats in turn | 2,110 | 1,177 |
| `ndjson > each:cef` | 736 | 639 |

`ndjson > field("event"):cef` went the other way, 496 to 521. The older build lacks later driver changes too, so the 25 ns isn't pinned on this one.

## Detecting a format

A record no format claims used to pay for its length: every marker was searched across the whole line. The detector tests the start of the line against the anchored markers first, and searches for the others only for the formats still possible and only as far as they can sit. Same bench, built with PGO and BOLT, the build before that change against the build with it:

| A line nothing claims, ns | before | after |
| --- | --- | --- |
| text, 64 B | 98.5 | 98.8 |
| text, 1 KB | 1,611 | 95.7 |
| text under a syslog header, 1 KB | 1,666 | 186 |
| the four-format stream, the last format remembered | 1,103 | 926 |
| text, 1 KB, with 16 grok formats registered beside the stock parsers | 2,573 | 2,524 |

The last row was the limit of that change: a grok parser's marker was searched for anywhere in the line. A pattern that can only match from the start of the line now anchors its marker there, and the same row, against the build before (3 alternating rounds, medians of rounds 2 and 3):

| A line nothing claims, ns | before | after |
| --- | --- | --- |
| text, 1 KB, 16 grok formats registered | 2,532 | 95.7 |
| text, 1 KB, 64 grok formats registered | 2,596 | 95.7 |
| text under a syslog header, 1 KB, 64 grok formats registered | 2,633 | 187.5 |

A grok pattern with no `^` is still searched for across the line.

Two builds disagreed on one case, measured on the layered driver. Without PGO the change cost a steady syslog source 26 ns a record (141 to 167), because the smaller search automaton turns on a prefilter that stops at every space. With PGO the cost was gone (110.6 before, 109.8 after). Turning the prefilter off gave back the mixed-stream gain on the PGO build (1,081 against 926), so it stays on.

Before it runs a named parser, the driver checks the parser's signature, unless the cost table says the parser rejects a line more cheaply on its own. The GELF parser is the case: its signature searches the line for two keys, about 28 ns at 256 bytes, where the parser refuses a line that doesn't start with `{` in about 8 ns. That saves about 23 ns per GELF attempt by the table. It's too small to see on its own under this host's run-to-run noise.

A literal shared by many signatures is found once. Its signatures are counted at its first hit, and a later hit visits just the `any_of` uses with a `verify`. On a 2,696-signature set from a user-agent rule table the pass went from about 23 us a string to 6 us (30 Nov 2026, one core, release build without PGO, host not recorded, indicative). Counting once cut the uses walked by 7%, and the rest is per-use work.

A line none takes costs a few hundred instructions, and a hit about as much over naming the format. Instructions a record over the corpus, `auto` over syslog, cef, leef, gelf, ndjson and xml (`instr_detect`, 11 Dec 2026):

| Record | `auto` | Named chain | Detection |
| --- | ---: | ---: | ---: |
| A line none takes | 554 | | 554 |
| syslog | 4,808 | 4,368 | +440 (+10.1%) |
| CEF | 14,748 | 14,424 | +323 (+2.2%) |
| LEEF | 10,484 | 10,194 | +289 (+2.8%) |
| NDJSON | 40,217 | 38,777 | +1,440 (+3.7%) |
| XML | 436,409 | 436,006 | +403 (+0.1%) |

NDJSON pays most: every JSON line opens with `{`, so it passes GELF's anchor, and GELF's `"short_message"` is then searched for across the whole line (1,020 of the 1,440, Callgrind). `candidates` with `ndjson` before `gelf` skips the scan, but then NDJSON takes every JSON line and GELF is never detected, so that order suits a stream known to carry plain JSON.

Text that opens with no marker of its own costs one table lookup. On the corpus syslog lines with a plain message, detection off takes 4,125.2 instructions a record and on takes 4,211.9 (+2.1%, `instr_detect`, 11 Dec 2026).

A file's header line parses in 136 ns under `auto`. Detecting it costs text that starts with a month's letters 4 ns a line, and a line with a `<PRI>` 1 to 4 ns for a check on its hostname (29 Nov 2026, bench host, `crates/grippo/benches/driver.rs`, PGO and BOLT).

## Framing JSON

The JSON splits find where a value closes by its brackets and quotes. They read a container 64 bytes a step on the masks `depth_within` uses, and only a block with a backslash outside a string, and the bytes after the last whole block, are read a byte at a time. A proptest over random bytes, cut anywhere, checks the two give the same record ends and the same state.

`instr_json_frame` frames each JSON object of the corpus in one call, in instructions a record. The byte scan against the block scan (6 Dec 2026, build host, 3 repeats, spread 0.00%):

| Split | byte scan | block scan | change |
| --- | --- | --- | --- |
| `json_concat` | 9,228.5 | 2,840.0 | -69% |
| `json_seq` | 9,609.7 | 3,128.5 | -67% |
| `json_array` | 9,341.3 | 2,943.8 | -68% |

The Lf and NUL splits don't use it.

`json_pointer` and the json-file container reach the same scan through each value's end, and a string that isn't inside a container reads 64 bytes a step too. `pointer` is each record as the one element of `/records` in a document with a field before it, and `file` each record as the `log` string of a json-file line. `file-many` and `file-struct` read the same line by hand with sonic-rs: `get_many` over `log` and `stream` with `log` left raw, and `from_slice` into a struct of the two with `log` decoded (11 Dec 2026, build host, 3 repeats, spread 0.00%):

| Split | Instructions a record |
| --- | --- |
| `json_concat` | 3,589.2 |
| `json_seq` | 3,921.3 |
| `json_array` | 3,682.1 |
| `json_pointer` | 4,406.2 |
| json-file | 3,547.5 |
| json-file by hand, sonic-rs `get_many` | 16,270.7 |
| json-file by hand, sonic-rs struct | 25,870.8 |

Before the string scan a json-file line cost 14,413.9 instructions, because the `log` string was read a stop at a time and an embedded record stops at every `\"`. It's now 4.6 times under `get_many` and 7.3 times under the struct.

`benches/framing.rs` frames 2,000 records of about 200 bytes whole, beside a memchr split of the same records one a line. The memchr arm finds the delimiters and does nothing else, so it is the floor, not a rival. Built with PGO and BOLT (`scripts/bench_optimised.py framing --features framing,format-cri --bolt`) and run on the quiet desktop pinned to a fast core after a warm-up, 8 Dec 2026:

| Split | Framer | memchr |
| --- | --- | --- |
| `lf` | 13.7 GiB/s | 21.7 GiB/s |
| `json_concat` | 4.1 GiB/s | 22.0 GiB/s |
| `json_seq` | 3.5 GiB/s | 21.7 GiB/s |
| `json_pointer` | 5.5 GiB/s | 22.2 GiB/s |
| json-file | 1.8 GiB/s | 22.7 GiB/s |

A JSON split runs at a fifth of the floor. The byte scan ran near 1 GB/s, unpinned. The json-file row predates the string scan above, which cut its instructions by 75%.

## Stream splits against hand-written code

A stream plan that holds nothing between inputs runs a stateless kernel over the next one. LF and NUL find their delimiters 64 bytes a step, or on x86_64 256 bytes a test when the first line is 256 bytes or more, and octet counting reads each count in place. A frame over the cap, cut short, malformed or not yet ended goes to the step machine, and so does every JSON and MessagePack split and every stream not in UTF-8.

`instr_msgpack_frame` splits Fluent Bit's 10,000 records (`apache_10k.mp`, 993,663 bytes). `rmp-serde` reads each value into serde's `IgnoredAny`. `marker` walks `rmp::decode::read_marker` by hand and checks nothing else. A `-chunk` arm reads 320 records a call, and a `-cut` arm the stream in 4,096-byte reads, rmp-serde holding a cut record and reading it again from its start. Per record: instructions in Callgrind against a580f9ee2, cycles pinned on the bench host, 3 repeats, 12 Dec 2026:

| Arm | Instructions before | Instructions | Cycles |
| --- | --- | --- | --- |
| `split` | 992.0 | 818.0 | 229.8 |
| `split-reuse` | 717.0 | 642.0 | 143.1 |
| `split-chunk` | 468.3 | 358.4 | 89.0 |
| `split-cut` | 483.8 | 378.6 | 96.4 |
| `rmp-serde` | | 1,053.7 | 242.9 |
| `rmp-serde-chunk` | | 1,000.8 | 230.7 |
| `rmp-serde-cut` | | 1,034.2 | 238.8 |
| `marker` | | 287.0 | 74.7 |
| `marker-chunk` | | 243.1 | 68.3 |

On the bench host, 13 Dec 2026, the split beats rmp-serde on every arm: 1.6 times a record a call and 2.8 in chunks. The marker walk beats the split 2.2 times a record a call and 1.5 in chunks.

A call on a MessagePack or JSON stream that holds no cut frame runs its split's loop straight over the input, and the loop stops at the input's end instead of trying for one more value. Instructions an iteration from `perf stat`, pinned to one core on the bench host, 3 repeats, 23 Dec 2026:

| Arm | Through the step machine | Straight over the input | Change |
| --- | --- | --- | --- |
| `split` | 772.0 | 678.0 | -12.2% |
| `split-reuse` | 565.0 | 467.0 | -17.3% |
| `split-each-reuse` | 489.0 | 413.0 | -15.5% |
| `split-chunk` (320 records) | 89,698 | 83,220 | -7.2% |
| `split-each-chunk` (320 records) | 74,497 | 74,421 | -0.1% |
| `split-cut` | 12,385 | 12,391 | +0.0% |
| `marker` | 287.0 | 287.0 | |

`concat` and `seq` with one record a call fell 2.6% and 2.4%, and `array` rose 1.4%. The LF, NUL and octet-counted rows didn't move.

`instr_json_frame` frames the corpus's syslog lines through `lf`, `nul` and `counted` (octet counting), and its JSON objects through `concat`, `seq` and `array`. Each arm runs through `frame`, which fills a `Vec`, and through `frame_each`, which hands each record to a closure. The hand loops are a `memchr` loop for LF, NUL and RS, a digit parse that skips each record unchecked for octet counting (`counted-hand`), serde_json's `StreamDeserializer` into `IgnoredAny` for `concat`, and a serde_json sequence visitor over `RawValue`s for `array`. Each hand loop is checked to end the same bytes grippo ends.

Instructions a record from `perf stat`, pinned to one core on the bench host, 3 repeats, 12 Dec 2026. A plain arm is a record a call with a new `FrameState`, `-reuse` a record a call with one state, and `-chunk` 320 records a call, divided by 320. "Before" is the build without the stream kernels:

On the bench host, 13 Dec 2026, the JSON splits beat serde_json 5.4 times for `concat` and 11 times for `array` in chunks. `seq` costs 7.6 times a `memchr` split at RS that never finds where a value ends. The JSON corpus holds fewer than 320 objects. A chunk repeats them. `seq-hand-chunk` instructions come from the pinned run. The `pointer` and json-file rows above didn't move.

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

The hand loops do less than grippo. They push no `Frame` to a `Vec`, skip the cap, `\r` and byte order mark checks, and `counted-hand` never slices a record. So each ratio is an upper bound on what grippo's framing costs.

Per-call framing: a record a call, `frame` costs 2.2 to 2.6 times its hand loop and `frame_each` 1.5 to 2.1 times. In chunks LF and NUL through `frame_each` beat the `memchr` loop, and octet counting costs 1.1 to 1.2 times its digit parse. The JSON splits beat serde_json 5.4 times for `concat` and 11 times for `array`. `seq` costs 7.6 times a `memchr` split at RS that never finds where a value ends. The JSON corpus holds fewer than 320 objects, so a chunk repeats them.

W3's `receiver.frame` falls 30.5%, from 76.4m instructions to 53.1m, and no other W1 to W7 row moves past 3.3%. The JSON, `pointer` and json-file arms move less than 1.4% and MessagePack `split` less than 1.6%.

## key=value delimiters of several bytes

`KvConfig`'s pair delimiter and separator are strings, so a source can write `a::1 | b::2`. The key=value parser reads every byte of a line, so each step on the way there was benched against the parser before it (27 Nov 2026, `parser.kv` in the costs bench, the old and new binaries run back to back), ns:

| Version | Hit, 256 B | Hit, 1 KB | Miss, 256 B | Miss, 1 KB |
| --- | --- | --- | --- | --- |
| one-byte delimiters, before | 169 | 580 | 254 | 969 |
| `starts_with` at each byte | 275 | 965 | 320 | 1,236 |
| a table of bytes that can start a delimiter | 234 | 814 | 226 | 873 |
| a scan of its own for one-byte delimiters | 180 | 594 | 184 | 666 |

Checking each byte for a multi-byte delimiter made the parser 1.3 to 1.7 times slower. A 256-entry table of the bytes a delimiter can start with means most bytes cost one lookup. One-byte delimiters, which nearly every source uses, get a scan of their own on the same tables. Misses ended up 28-31% faster than before, and hits within 7%.

A kv reading is held to the one it follows by 59 fixed cases. Out of tree, 2,000,000 generated lines across 10 delimiter pairs, both whitespace modes and `standalone` on and off gave that reading's output (30 Nov 2026).

## CSV and logfmt against what a developer would write

`instr_csv` reads the 16 corpus CSV files, each as its own stream with a header row. `instr_logfmt` reads the 25 corpus logfmt lines, one a call, and its `query` and `prometheus` arms read the WPT URL query strings with the corpus access logs' query strings, and the corpus Prometheus and OpenMetrics lines. Every arm sums the bytes of the values it reads.

Before any arm is counted, the examples hold grippo and the csv crate to the same values record by record. They hold grippo and the split that names fields to the same names and values on every line, and on five written lines with both quotes, quoted keys and tabs.

That split trims ASCII whitespace where the parser trims Unicode whitespace and doesn't repair broken UTF-8. It writes every bare key in line order, where the parser writes one last and only when the line gives it no value. No corpus line needs any of these and the check sets field order aside. The plain split keeps escapes and the regex skips bare keys. The CSV pass and the regex (13 Dec 2026, bench host, 5 repeats, instruction spread under 0.01%):

| Arm | Instructions | Cycles |
| --- | --- | --- |
| grippo `CsvReader`, a pass of 557 records | 1,184,111 | 369,333 |
| csv crate `read_byte_record`, the same pass | 6,056,065 | 1,045,881 |
| the regex crate's `captures_iter`, a logfmt line | 35,237 | 8,012 |

CSV runs 5.1x under the csv crate, because each header name is quoted once when the header is read rather than on every record.

The `grippo_columns` arm reads the same files with no header row, so each record names its columns `column_<n>`. It takes 802,100 instructions a pass against 1,563,400 before the name table (20 Dec 2026, build host). The `grippo` arm, which names columns from a header, takes 1,103,291 against 1,119,843 (bench host, 3 repeats, spread 0.01%).

The logfmt arms, instructions a line (build host, grippo at df10da1be, 16 Dec 2026, `scripts/bench_optimised.py --instructions`, 3 repeats, spread 0.00%):

| Arm | Instructions |
| --- | --- |
| grippo `Kv::logfmt` | 2,300.8 |
| grippo's default `Kv`, which reads each pair where it sits | 1,683.8 |
| a hand-written split, a line | 2,051.0 |
| the same split naming each field to a sink, escapes undone | 3,006.9 |

logfmt takes 23% fewer instructions than the split that writes the same fields. The plain split writes nothing, so it is the floor.

## Formats over the crates they wrap

The http, ini, toml, msgpack and protobuf parsers each wrap a crate, so their examples count what grippo adds on top of it. W3C has no crate, so `instr_w3c` reads against the csv crate and a hand-written split that reads quoted values and `-` as grippo does. Every arm checks the bytes are UTF-8 where grippo does and writes the same fields and hints into a sink. Each example holds the arms to grippo's fields before anything is counted.

Each arm does grippo's checks too. The split and the csv arm quote names as grippo does and reject a row with the wrong column count. The rmpv arm rejects bytes after the map, and the toml, rmpv and prost-reflect walks hold each document to grippo's depth and field-name limits. The httparse arm reads the headers that bound a body, names the body's format and gives the same parse result, though the corpus holds `curl -I` output with no bodies.

Instructions an iteration, cycles in brackets (`scripts/how_fast.py`, bench host, 13 Dec 2026, 5 repeats, instruction spread up to 0.4%):

| Format and input | grippo | The alternative | grippo over it |
| --- | --- | --- | --- |
| W3C, 2 IIS files of 8 lines | 39,750 (9,650) | hand split 41,509 (9,586) | 0.96x |
| | | csv crate 571,073 (99,536) | 0.07x |
| HTTP, 3 corpus header blocks, no body | 12,212 (2,368) | httparse 14,453 (3,368) | -15.5% |
| INI, 4 corpus files | 1,310,721 (375,997) | configparser 1,316,596 (376,998) | -0.4% |
| TOML, 266 toml-test valid files | 4,127,080 (2,070,739) | toml 4,128,656 (2,092,372) | -0.04% |
| MessagePack, 162 maps | 3,687,441 (1,413,771) | rmpv 3,855,846 (1,462,153) | -4.4% |
| OTLP protobuf, 226 `LogRecord`s from 178 files | 17,152,305 (6,789,915) | prost-reflect 17,296,906 (6,717,199) | -0.8% |

INI costs what configparser costs. The protobuf row reads the OpenTelemetry logs example and the 177 OTLP log files the OpenTelemetry Collector Contrib tests expect as output.

W3C runs 14.4x under the csv crate and 4% under the split, because it finds where each value ends eight bytes at a time. HTTP runs 15.5% under httparse since it lowercases each header name and the content type on the stack (the Techniques table above). It made new strings before and ran 10.3% over. TOML is level with the toml crate it wraps, at 0.04% under.

TOML, MessagePack and protobuf write through one tree walker, which passes each field name down the walk rather than keeping a copy of every key. That put MessagePack and protobuf under the crates they wrap. In the 11 Dec build-host run prost-reflect's decode alone took 13,086,874. That leaves grippo's walk at 4,317,996 to prost-reflect's 4,439,819. With glibc's malloc cache off (`--tcache 0`) the walker's cut over the copying one grows: TOML -15.8%, MessagePack -31.7%, protobuf -23.8%, where the default cache gives -7.4%, -19.4% and -15.1%.

Every parser writes a number as the text it read, and `value.number()` reads it when the sink asks. Reading costs 2 ns for `42` and 31 ns for a fraction of 17 digits. A sink that reads every value adds about 1% to a JSON record with one or two numbers, 28% to one that is mostly numbers, and 4% across our real lines (29 Nov 2026, bench host, PGO and BOLT, `crates/grippo/benches/lines.rs`).

## User agents

`UaParser` reads a user agent string the uap-core way, with the rules passed in. Each rule's regex is rewritten before it builds, as ua-parser does: `\d`, `\D`, `\w` and `\W` become their ASCII sets, and a `{0,N}` or `{1,N}` outside a class, with N of 100 or more, reads as `*` or `+`. The second changes an answer only on a run longer than N, and it keeps the build small: uap-core's text has 416 such repeats, and kept as written they cost 3.2x the memory (30 Nov 2026, the rules ua-parser 0.2.2 bundles).

Each rule's regex is walked for the literals any match must contain: exact strings while there are 16 or fewer, classes of 4 characters or fewer spelled out, and atoms of at least 3 bytes for browsers and operating systems and 2 for devices (ua-parser's lengths). The condition becomes one signature per AND clause, up to 64 a rule, in one `SignatureSet` per domain. The literals are read from the pattern as written, and a folded rule's signatures fold ASCII case in the set. A clause keeps only its rarest literals: one that more than 9 clauses of the table list is dropped from a clause that holds a rarer one, and a rule's repeated clauses are dropped. A rule past 64 clauses gets one signature of its literals that are always required and one set of which any will do.

A string's candidates are the rules whose signatures fire, plus the rules with no literal worth searching for, tried in rule order until one matches. The regex still runs on each candidate, so the answer is always the regex's.

Over uap-core's test files (the rules and test files ua-parser 0.2.2 bundles):

| | Browser | OS | Device |
| --- | ---: | ---: | ---: |
| Rules | 362 | 201 | 633 |
| On the `Regex` tier | 304 | 143 | 597 |
| Always tried | 2 | 0 | 1 |
| Signatures, before to after pruning | 841 to 841 | 327 to 327 | 2,698 to 1,885 |
| Test strings | 14,551 | 491 | 16,124 |
| Candidates a string, before to after | 4.68 to 5.16 | 2.96 to 2.96 | 11.70 to 13.46 |
| Regexes run a string, before to after | 2.36 to 2.61 | 0.94 to 0.94 | 4.55 to 6.15 |

The three rows with a pair of figures were counted on the committed lists of the corpus's `uap-core`, every list against each domain's rules, with the clauses as they were before pruning and after. Pruning leaves a few more candidates, and each costs one regex run, where a visit of a signature cost more.

Against ua-parser 0.2.2 on the corpus's strings, from `crates/grippo/examples/instr_ua.rs` on the bench host (26 Dec 2026): browser 7,395 instructions a string against 12,476 and 1,091 ns against 1,840, operating system 7,301 against 11,583 and 1,043 ns against 1,791, device 32,236 against 33,407 and 5,564 ns against 6,694. On 6 Dec the device row was 57,097 instructions before pruning and 32,494 after. `crates/grippo/benches/ua.rs` times each domain and all three against ua-parser 0.2.2 on the test files under `GRIPPO_UAP_CORE`.

87% of the rules run on the meta regex engine, nearly all for an unbounded repeat. The always-tried browser rules are `(UC? ?Browser|U3)[ /]?(\d+)\.(\d+)\.(\d+)` and `([MS]?IE) (\d+)\.(\d+)`, whose `U3` and `IE` are under 3 bytes. `UaParser::tier_counts` gives the tier split for any table.

A rule starts on the bounded backtracker and buys a DFA once the bytes it has read would repay one. User agent rules buy the lazy DFA alone, because the dense one costs millions of instructions and repays them only on long texts. Other matchers can still buy the dense DFA: without it, a key=value loop over a long line runs 48% more instructions.

## Against ripgrep

ripgrep is the fastest line search we know of, so it sets the floor for rejecting lines. The same 207 MB file of 332,500 reference lines, warm in the page cache, with the regex each grok pattern expands to given to `rg -c` (27 Nov 2026):

| Pattern | Lines that match | grippo, parse every line | `rg -c` |
| --- | --- | --- | --- |
| `^%{TIMESTAMP_ISO8601} %{LOGLEVEL} %{GREEDYDATA}` | 2,000 | 0.010 s, 30 ns a line | 0.28 s |
| `%{SYSLOGTIMESTAMP} %{SYSLOGHOST} %{DATA}...: %{GREEDYDATA}`, unanchored | 13,440 | 0.097 s, 291 ns a line | 0.09-0.11 s |

The two aren't doing quite the same job. grippo's figure is parsing lines already split in memory, fields included, and rg's includes reading the file and finding the line ends. Even so, for a pattern anchored at the start grippo rejects a line from its first few bytes, where rg runs the regex over all 207 MB. For an unanchored pattern grippo is level with rg while also writing every field.

## Scrubbing a line

A 256-byte log line with nothing to redact cost 5.9 us through `Scrubber::bundled()`. A profile put 40% of that in the PII layer, which ran six regexes over every line, and 15% in the text layer comparing each `key=value` name with all 97 credential terms.

One search over all the PII patterns now says which checks have a candidate, and only those run. A name is compared only with the terms that end in its last letter. Both give the answers the old code gave: the gate against each check's own pattern on the fixtures, the term index against trying every term on 2,600 names.

Built with PGO trained on the bench (28 Nov 2026, bench host, 3 alternating rounds, medians of rounds 2 and 3, widest spread 0.03), a line with nothing to redact went from 5.91 to 3.41 us and a line with a token from 7.51 to 4.81.

What a line costs depends on which rules its words wake. A rule runs its regex when one of its keywords is in the line, and the generic key rule's keywords are everyday words: access, api, auth, key, credential, creds, passwd, password, secret and token. Of 16,834 real lines, 7,241 name some rule's keyword and 5,302 name one of those ten.

The lines below differ by a word or two (29 Nov 2026, bench host, PGO and BOLT, one core, `cargo bench --bench scrub`, medians of 3 rounds, widest spread 0.08), us a line:

| 256-byte line | before | keys from separators | keywords on a DFA |
| --- | --- | --- | --- |
| no rule's keyword | 3.66 | 2.12 | 1.83 |
| a token rule's prefix with no token after it | 3.74 | 2.24 | 2.00 |
| a word the generic key rule looks for | 4.13 | 2.59 | 2.36 |
| that word with a value, which the rule's entropy floor drops | 4.85 | 3.50 | 3.32 |
| a token to redact | 4.40 | 3.09 | 2.86 |

Two changes, each its own pair. The text layer masks the value after a credential's `key:` or `key=`. It read every word of the line and looked past it for a separator, twice, and it finds each separator and reads the key back from it. The search for the rules' 244 keywords ran on aho-corasick's default automaton for a set that size, which takes several steps a byte. It runs on a DFA, 337 KB where the default took 48.

- A token rule that finds nothing costs 0.17 us: its regex starts at the prefix.
- The generic rule's regex reads the whole line, 0.53 us here, and 1.5 us when it matches and the match is dropped.
- A token line took 4.72 us when the scrubber ran each rule's regex a second time over its match to read the secret's group. A rule with no group skips that run, and the others try it from the match's start first.
- Of the 1.83 us, a profile puts 29% in the search that picks the PII checks and 25% in the keyword search. Both read every byte of the line.

### Real lines

Real lines cost more than the generated ones: they are longer, name more rules and hold more numbers. 16,834 of them, 623 bytes on average, through `GRIPPO_SCRUB_LINES` (29 Nov 2026, bench host, PGO and BOLT, one core, medians of 3 rounds, widest spread 0.06), us a line:

| Layers | first | email from at signs | PII search past ASCII | rule DFA cache 8 MiB |
| --- | --- | --- | --- | --- |
| every layer | 15.8 | 14.4 | 12.6 | 10.0 |
| without the PII checks | 8.25 | 8.23 | 8.24 | 5.62 |
| the secret rules alone | 5.62 | 5.65 | 5.88 | 3.13 |

So the secret rules take about 3.1 us, the text layer 2.5 and the PII checks 4.4.

- The email check tried every word of a line that held an at sign, and a JSON log holds one in `@timestamp`. It reads back from each at sign to the words that run up to it.
- The search that picks which PII checks run had to read a whole line on a much slower engine when the line held a character past ASCII, because its patterns hold word boundaries. 139 of the 16,834 lines do, and they cost 600 us each. Past ASCII it searches the same patterns with the boundaries left out, which matches wherever they do and a little more, and each check still runs its own pattern.
- The 101 generic rules, a keyword then up to 50 loose characters, an operator and a value, were 97% of the secret rules' time. Their counted runs build many DFA states, and at the regex library's 2 MiB a rule's cache filled, cleared and built again on the same line. At 8 MiB they run at DFA speed. On the real lines it costs about 2.3 MiB more memory a thread.
- 84 of those rules now search from each occurrence of their keywords, held to start at the run that ends there, where they searched the whole line: the secret rules on the real lines take 2.86 us where they took 3.27. A rule qualifies when every match of what follows its leading run starts with one of its keywords, checked from its regex. On a 256-byte line that names a keyword with no value after it, the extra keyword pass costs 5%.

## Whole workloads, in instructions

The benches above run one primitive. The `instr` bench in `crates/grippo-bench` counts the instructions of a whole application step on corpus data, so a change that moves cost between stages shows. Each workload is a Gungraun bench and each arm a named id that runs one iteration `N` times under `perf stat -e instructions:u`. Only the bench call counts, so reading, building and freeing the setup drop out. The config sets `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`, because glibc's malloc cache moves a run's counts by about 3%. A bench reads the committed corpus from the directory `BENCH_FIXTURES` names, else the `corpus` bundle beside its executable, else the crate's `benches/instr/fixtures` when cargo started the bench. A run with none of these stops, and never reads the working directory. It reads the committed tier alone, whatever the local cache holds. Each row carries a fingerprint of the records the arm reads, in the order it reads them, and a setup with none stops the run.

An arm over a fixture of B records runs one ordered pass over it an iteration, so its row is the instructions of one pass and a record costs that over B. An arm commits two digests, or one where a pass gives no values. One folds what each record counts, a length or a number of matches, in order, and the run fails when an iteration returns another. The other hashes the values themselves: each field, the masked text, which rule matched. Setup takes it over one pass before the count starts, after the pass that warms the arm, so it costs the row nothing and stays out of the first-iteration count.

`tests/arm_digests.rs` rebuilds both digests from the committed records with a reader outside grippo: `serde_json` for JSON and the OTLP twins, the `regex` crate and `jiff` for the access log, `roxmltree` for Sysmon XML, and a regex reading of RFC 5424 and RFC 3164 for syslog. Nothing outside grippo reads what the bundled scrub rules mask, so five patterns say what these events and messages lose. The test then runs one pass of every arm against its digests, so a change in what the defaults mask fails it with no bench run.

The W benches run on [bench-harness](https://github.com/hyperi-io/bench-harness-rs), our public bench harness for Rust on Gungraun. It grew out of Derek's own benches over the years into a generic harness any Rust project can use. A run fails unless every iteration did its work and setup stayed out of the count. Each row records how noisy the CPU was.

Gungraun (iai-callgrind before its rename) has been Derek's go-to bench tool for years. A big thank you to [its maintainers](https://github.com/gungraun/gungraun).

```sh
hyperi-ci bench install-runner
cargo bench -p grippo-bench --bench instr -- --default-tool=perf
```

Gungraun rejects a runner of another version than its library. The first line installs the `gungraun-runner` that `Cargo.lock` resolves to under `$CARGO_HOME/gungraun-runner/<version>`, and sets `GUNGRAUN_RUNNER` for the CI steps after it. Anywhere else, set `GUNGRAUN_RUNNER` to that path for the `cargo bench`, because the bench binary reads it when it is built. It needs hyperi-ci 2.17.31 or later.

A saved executable runs outside cargo, with `gungraun-runner` on `PATH` and `--home` and `--workspace-root` given: `./instr --bench --default-tool=perf --nocapture --home DIR --workspace-root DIR`. The arm inventory is written under `--home`, so a run without it stops.

A record costs the count over `N`. W1's `flat15-count` reads 13,319.9 where the example it replaced read 13,319.4. The table below is from those examples on a 32-core x86_64 build host, on 2 Dec 2026: the release profile with CPU flags and fat LTO, no PGO or BOLT. Each count ran three times, and the spread is the widest repeat's distance from the others as a percent of their mean.

`--control` builds the tree a second time and reads it against the first. They must agree within the spread, or 0.01% where the repeats agree exactly, or the run is void.

A change is read with `--base REV`, which builds REV and then the working tree in one worktree and reads the tree against REV. The same code built in another directory doesn't count the same: `instr_scrub`'s fields-clean moved 0.43% between the worktree and a copy of it on 9 Dec 2026. A copy can also reuse an earlier copy's build, paths compiled into it included. A count `perf` scaled from part of a run voids the run. A hybrid CPU does that when a run moves between core types, so pin it there with `--pin`.

| Workload | Largest change | The spread it was read against |
| --- | --- | --- |
| W1 | 0.020% | 0.060% |
| W2 | 0.000% | 0.010% |
| W3 | 0.277% | 0.418% |
| W4 | 0.054% | 0.068% |
| W5 | 0.001% | 0.016% |

W3 is the noisy one. Its `has` arm moves 4.8% between runs of one binary on the build host. [Why a count moves between runs](#why-a-count-moves-between-runs) has the cause and the setting that stops it.

The gates: an always-on change adds at most 2% instructions a record on W1 and W5, and a default-on one needs 5% fewer on two of W2 to W4. A change from 2% to 5% ships with its capability-against-cost case in the pull request. [Elapsed time on a quiet host](#elapsed-time-on-a-quiet-host) times the same loop, and [the scrub hot path against main](#the-scrub-hot-path) holds each scrub change to those gates.

## W1, a loader

JSON records by field count, nested or flat: five `flat15` and five `flat30` from the attack-data and cloudevents-audit sources, and 935 `nested15`, all but three from lab-beats. `typed` is a `serde_json` map a record, as a column loader holds a row, flushed every 10,000. `store` copies each record into the last 10,000.

| Arm | Instructions a record, build host | Spread | Elapsed a record, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| flat15-count | 12,827 | 0.00% | 707.6 ns | 0.30% |
| flat15-fields | 20,172 | 0.00% | 1,201.9 ns | 2.99% |
| flat15-typed | 43,382 | 0.01% | 3,459.6 ns | 0.40% |
| flat15-store | 31,484 | 0.00% | 2,344.8 ns | 0.40% |
| flat30-count | 22,795 | 0.00% | 1,219.9 ns | 1.88% |
| flat30-fields | 34,853 | 0.00% | 2,094.0 ns | 0.58% |
| flat30-typed | 80,295 | 0.00% | 6,309.6 ns | 3.85% |
| flat30-store | 57,906 | 0.00% | 4,416.8 ns | 0.41% |
| nested15-count | 21,703 | 0.00% | 1,193.4 ns | 0.88% |
| nested15-fields | 31,724 | 0.00% | 1,942.3 ns | 1.28% |
| nested15-typed | 59,152 | 0.00% | 4,484.8 ns | 0.60% |
| nested15-store | 38,701 | 0.00% | 3,185.7 ns | 0.42% |

The parser is 64% of a flat15 `fields` record's instructions and 59% of its time. Typing and building the row costs more than parsing: the parser is 30% of the instructions of a `typed` record and 20% of its time.

## W2, a transform

Access log lines the common log format reads, from the apache-http-logs and nasa-http sources. Each arm adds one step to the grok parse of `COMMONAPACHELOG`: two substitutions on the request, three converts, a date read as `%d/%b/%Y:%H:%M:%S %z` and written as RFC 3339, and two CEL conditions.

| Arm | Instructions a line, build host | Spread | Elapsed a line, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| grok | 5,008 | 0.00% | 371.3 ns | 1.23% |
| gsub | 7,195 | 0.00% | 595.6 ns | 0.62% |
| convert | 5,956 | 0.00% | 460.0 ns | 0.39% |
| date | 7,793 | 0.00% | 609.4 ns | 2.89% |
| conditions | 9,258 | 0.00% | 653.0 ns | 1.64% |
| all | 15,175 | 0.00% | 1,246.3 ns | 1.63% |

The steps add 10,167 instructions over the grok, twice its own cost, and 875 ns, 2.4 times. The two conditions are the dearest at 4,250 instructions and 282 ns, and the date step costs 238 ns.

## W3, a receiver

Syslog lines, most from daemons we ran (`own-syslog`), the rest from the jc source and `logtriage`'s made-up samples, each arm adding a step to the last: the line cut from a stream at its LF, the `syslog` parser, the message against 1,008 literals, five `has()` rules, and `Scrubber::bundled()` over the fields. The literals are words of other corpus sources, so a hit is the exception.

| Arm | Instructions a line, build host | Spread | Elapsed a line, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| frame | 385 | 0.00% | 25.2 ns | 0.48% |
| parse | 7,723 | 0.00% | 521.0 ns | 1.13% |
| literals | 9,557 | 0.14% | 685.1 ns | 1.99% |
| has | 16,712 | 4.82% | 1,108.0 ns | 2.20% |
| scrub | 64,469 | 0.23% | 5,942.2 ns | 0.79% |

Scrubbing adds 74% of the line's instructions and 81% of its time, so its instructions run slower than the rest. The framing is 0.6% of the instructions and 0.4% of the time.

## W4, an agent

Sysmon events from the attack-data source, each a Windows event as one line of XML of about 1.8 KB. `copy` is the event copied into a reused buffer, which every arm pays. `filters` is twelve CEL `when` filters as one set over the XML record. `mask` is a scrubber with one rule, masking the host name. `scrub` is `Scrubber::bundled()`.

| Arm | Instructions an event, build host | Spread | Elapsed an event, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| copy | 259 | 0.08% | 46.6 ns | 1.91% |
| filters | 100,700 | 0.00% | 7,395.0 ns | 0.71% |
| mask | 244,648 | 0.00% | 18,020.1 ns | 0.66% |
| scrub | 253,405 | 0.06% | 18,277.1 ns | 0.51% |
| all | 596,946 | 0.06% | 45,561.5 ns | 0.66% |

A one-rule scrubber costs 97% of the default one's instructions on XML and 99% of its time, so the walk of the record is the cost and the rules are not.

The opt-in regional PII checks left `mask` 383 instructions an event (0.096%) over the build before them, with none enabled (10 Dec 2026, build host). Under Callgrind every per-record scrub function ran the same exclusive count in both builds (`Gate::may_find` 8,829,865 over 2,000 events), and the whole run differed by 0.08%, in `memcpy`, `free` and `malloc`. So the gap is code layout from fat LTO, not work.

## W5, hostile records

The corpus JSON records with the most numbers for their bytes, or the most fields. `numbers` are the 16 with the most numbers for their bytes, into a byte count and into typed rows. `wide` is the one record of 100 fields or more, which has 194: `wide-fields` parses it into `Fields` and asks the kind of one value, a list, and `wide-json` asks the same of the raw JSON. `held-store` copies it into the last 10,000.

| Arm | Instructions a record, build host | Spread | Elapsed a record, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| numbers-count | 67,082 | 0.00% | 3,710.4 ns | 1.10% |
| numbers-typed | 190,176 | 0.02% | 20,388.1 ns | 0.51% |

The `wide` and `held-store` counts are on [the release page](success-table.md#whole-workloads). Reading one value from a wide record costs 4.2 times the instructions through `Fields` as from the raw JSON because the parse writes every field first.

## Checking a record whole

A read of a raw JSON record stops at the value it finds. `Json::is_valid` checks the whole record, which a CEL filter runs under `Options::whole_record` and a layer cache runs from `LayerCache::checked`. `instr_open` puts the check beside the read: `json-wide` is the one record of 100 fields or more, `json-mid` the 16 widest of 12 to 18 fields, nested ones included, and `xml` the W4 Sysmon events, read at one value and walked whole. `xml-paths` reads two values of each through `xml::Paths` under the event's namespace, and `xml-paths-strict`, which came after the run below, does with `checking_names` on.

Instructions a record on the bench host (26 Dec 2026):

| Arm | Instructions |
| --- | ---: |
| json-wide-find | 31,190 |
| json-wide-valid | 89,775 |
| json-mid-find | 4,354 |
| json-mid-valid | 10,301 |
| xml-find | 2,394 |
| xml-walk | 61,275 |
| xml-paths | 11,010 |

The check costs 2.4 to 2.9 times a read of one key, so it is off by default. A record that opens as an object is still checked to end as one, which reads the two ends only. No W3 to W5 arm opens a layer or checks a record, so the checks move none of their rows. XML has no check short of the walk, which is why a mounted XML document is still read in place.

## Elapsed time on a quiet host

`scripts/bench_optimised.py --elapsed` times the same loop as the instruction counts: (the time at `N` less the time at 0) / `N`, with `N` sized so an arm runs for 2 s. The elapsed columns above are from the quiet desktop, a desktop with a hybrid CPU, on 2 Dec 2026. Each run was pinned to its first core, a fast one, with `taskset -c 0`, after a 45 s warm-up. The kernel was 7.0.0-44 and glibc 2.43. The examples were built on the host, release profile with the CPU flags and fat LTO, no PGO or BOLT.

Each arm ran nine times, with the two builds taking turns in each repeat. The figure is the median, and the spread is the middle half of the repeats over the median, because the host stalls for a repeat or two and adds up to 40% to it. The load average before W1 was 0.49. Before each later workload it was 1.00 to 1.04, which is the harness's own pinned process, and a desktop session was also logged in.

`--control` read the tree built a second time against the first. Every example built twice has the same checksum on this host, so the control measures the host and the harness and not the build.

| Workload | Largest change | The spread it was read against | Arms within the spread |
| --- | --- | --- | --- |
| W1 | 0.872%, flat15-fields | 3.026% | 12 of 12 |
| W2 | 2.632%, date | 3.190% | 6 of 6 |
| W3, 15 repeats | 0.178%, has | 2.351% | 5 of 5 |
| W4 | 1.170%, copy | 2.934% | 5 of 5 |
| W5 | 1.154%, wide-json | 3.246% | 5 of 5 |

W3 ran twice. At nine repeats its `frame` arm read -0.667% against a 0.477% spread, 0.17 ns on a 25 ns arm, so it ran again at 15, which is the row above. The W3 table is the nine-repeat run.

## Why a count moves between runs

W3's `parse`, `has` and `scrub` arms count differently from one process to the next, in a few steady values. On the build host `has` moved 4.8% between runs of one binary. On the quiet desktop, at `N` of 100,000, `parse` counted from 823.8 to 844.0 million in twelve runs, 2.4% apart, and `has` 0.6%. The setup alone counted the same every run (0.002%), and so did `frame`, which allocates nothing per record.

These settings were tried on `parse`, pinned to one core with address randomisation off, twelve runs each:

| Setting | Range of the twelve counts |
| --- | --- |
| none | 2.379% |
| `GLIBC_TUNABLES=glibc.malloc.tcache_count=0` | 0.000% |
| `MALLOC_ARENA_MAX=1` | 2.251% |
| the `rep movsb` copy path off | 2.409% |
| the `rep stosb` fill path off | 2.375% |
| both off | 2.238% |
| `MALLOC_PERTURB_=165` | 2.923% |
| trim threshold and top pad raised | 2.414% |

Address randomisation off changed nothing (`has` ranged 0.679% either way), and neither did moving the start of the stack by 0 to 128 bytes. Only turning off glibc's per-thread malloc cache stopped it. Then ten runs of `has` counted 1,117,647,995 to 1,117,648,249, and W3's instruction arms ranged at most 0.015% over five runs, except `scrub`, which still ranges 0.11%.

The cost is the slow malloc path. `parse` takes 10,472 instructions a line with the cache off against 7,600 to 7,800 with it on. What differs between processes inside the cache wasn't found. For an A/B of allocation-heavy code, run `env GLIBC_TUNABLES=glibc.malloc.tcache_count=0 python3 scripts/bench_optimised.py ...`, or read many runs of each build.

## Threads and async on a tokio worker

Each thread keeps its scratch buffers between calls, but only when a buffer's room after a read is 64 KiB or less, so a thread holds 6 kinds and 384 KiB at most. Room after one read, in bytes (6 Dec 2026, the buffer's capacity, generated record):

| Buffer | The read | Room, bytes |
| --- | --- | --- |
| Key index, `read_keys` | 20 keys, 811 bytes | 1,280 |
| | 300 keys, 15 KB | 20,480 |
| | 1,700 keys, 89 KB | 81,920, freed |
| Path slots, `Paths::read` | 10 paths | 504 |
| | 500 paths | 24,024 |
| | 2,000 paths | 96,024, freed |
| Record walk | 40 values | 320 |
| | 4,004 values | 16,512 |
| | 40,004 values | 262,272, freed |
| Grok steps | a 5-field line pattern | 192 |
| Grok capture slots | a repeated group, 2 captures | 48 |

One record against tokio's 10 to 100 us between awaits. Bench host, PGO and BOLT, parsing from 28 Nov 2026 and scrubbing from 29 Nov:

| Work | A record |
| --- | --- |
| `syslog` | 85 ns |
| `syslog > ndjson`, a 240-byte JSON message | 417 ns |
| scrub a generated 256-byte line with nothing to redact, stock rules | 1.8 to 3.3 us, by the keywords it names |
| scrub a real log line, 623 bytes on average, stock rules | about 10 us |

The calls past that rule, on a shared build host, release build, fastest of N runs, so read each within 2x (7 Dec 2026):

| Work | Cost | Run it with |
| --- | --- | --- |
| scrub a big record, generated log lines | 31 us at 4 KiB, 577 us at 64 KiB, 9.9 ms at 1 MiB, 175 ms at 16 MiB | `sized(Work::Scrub, ..)` |
| parse a big XML record | 34 us at 2.2 KiB, 1.1 ms at 64 KiB, 18 ms at 1 MiB | `sized(Work::Xml, ..)` |
| parse a big NDJSON record | 193 us at 64 KiB, 3.4 ms at 1 MiB | `sized(Work::Json, ..)` |
| decode, by output | gzip 99 us for 64 KiB, 25 ms for 15 MiB. zstd 4.3 ms and snappy 6.8 ms for 15 MiB | `sized(Work::Decode, ..)` on the input's length |
| build an engine | `Scrubber::bundled()` 130 ms, `UaParser` on uap-core 236 ms, the 200 stock grok composites 664 ms, one grok 5.3 ms, 986 CEL filters as a `ProgramSet` 1.2 ms, a `ParsePlan` 11 us | `build` |
| a batch, 1,000 real lines scrubbed | about 10 ms | your pool |
| a loop over `frames()` | no yield between frames a read buffered | `consume_budget().await` a record |

`block_in_place` against `spawn_blocking`, the loop yield and the lateness run:

- `off_worker` as `block_in_place` hands the worker's other tasks to a new thread for 0.02 to 0.2 us, against 15 to 30 us for a `spawn_blocking` round trip.
- One line a record (`consume_budget().await`) gives the runtime its turn at 9.3 ns.
- One run beside four 1 MiB scrubs, 4 cores of a loaded host (7 Dec 2026): a 1 ms ticker's median lateness fell from 28 ms to 4.6 ms with `sized`, its p99 rose from 119 ms to 453 ms, and the scrubs fell from 168 to 66.
- The stock scrub rules build in about 130 ms (also in the `grippo::tokio::build` rustdoc).

What sharing costs, from `crates/grippo/benches/threads.rs`:

Every case runs with one engine for all threads and with an engine a thread. The figure is the first time over the second, so 1.00 is free (29 Nov 2026, bench host, PGO and BOLT, pinned to its 8 like cores, medians of 3 rounds).

| Shared by | 1 thread | 2 | 4 | 8 |
| --- | --- | --- | --- | --- |
| a plan, `syslog > cef` | 1.00 | 1.00 | 1.10 | 1.04 |
| a plan, `syslog > auto` | 1.00 | 1.00 | 1.02 | 1.11 |
| a `Scrubber`, clean line | 1.01 | 1.00 | 1.00 | 1.02 |
| a `Scrubber`, a secret found | 1.05 | 1.12 | 1.07 | 1.08 |
| `syslog > cef`, counters recorded | 1.00 | 1.20 | 1.33 | 1.30 |
| the same through `plan.batch()` | 1.00 | 1.00 | 1.08 | 1.04 |
| `syslog > auto`, counters recorded | 1.00 | 1.22 | 1.23 | 1.42 |
| the same through `plan.batch()` | 0.99 | 1.00 | 1.12 | 1.10 |
| a `Grok` on native steps, a short line | 1.02 | 1.03 | 1.02 | 1.04 |
| the same, first parsed on a worker | 1.00 | 1.00 | 0.98 | 1.01 |
| a `Grok` on native steps, an access-log line | 1.02 | 1.02 | 1.00 | 0.94 |
| a `Grok` on the regex, a repeated group | 1.02 | 1.03 | 1.02 | 1.05 |
| the same, first parsed on a worker | 1.00 | 1.18 | 1.09 | 1.10 |
| a `Grok` on native steps, counters recorded | 1.00 | 1.23 | 1.24 | 1.91 |
| a plan of that `Grok`, counters recorded | 0.99 | 1.40 | 1.43 | 1.56 |
| the same through `plan.batch()` | 1.00 | 1.00 | 1.00 | 1.01 |

- A plan and a scrubber are shared for nothing. A figure up to 1.1 at 4 and 8 threads is this bench's spread.
- Counters cost 20 to 40% from two threads up, with a recorder that keeps each as one atomic, and a short grok line up to 90% at 8. `plan.batch()` takes that back.
- A grok pattern on native steps is shared for nothing too. A pool inside the parser had cost a short line 7 to 12%, and 35 to 64% once a worker had parsed first. A pattern on the regex still borrows the regex's own cache from a pool, 9 to 18% in that case.
- A thread's time with an engine to itself still rises with the count, 323 ns to 727 ns for `syslog > cef` from 1 thread to 8, whatever is shared. That is why the figure is a ratio.

## When to count cycles

An instruction count misses a load that waits on a store. A record written in 8-byte parts and read back by one 32-byte copy waits about 13 cycles on an Intel core. We have met it in three places. It builds a field and then pushes a copy onto the list. It passes a one-byte error beside its value through `?`. Or it copies short input and reads it back wider. The fixes are to make room and write each field in place, keep the error apart from the value and load short input where it lies.

So count cycles too when a change alters how records or fields are handed over: `scripts/bench_optimised.py instr_csv --instructions --side --base REV --pin 0 --features format-csv`. It prints cycles and branch misses an iteration for each build, and on an Intel core the held loads (`ld_blocks.store_forward`) with the most they can cost. The event also counts some loads that didn't wait, so the cycles decide. Run it on an idle host.

A bench that loops over a small corpus lets the CPU learn its branches. A change that cost 6% more cycles on one looped 320-line NDJSON chunk was level over 419,840 records read once, so check a small loss on records that don't repeat.

## The scrub hot path

`crates/grippo/examples/instr_scrub.rs` runs `Scrubber::bundled()` over a clean 200 B and 1 KB JSON line, a 200 B line with one token, `scrub_text_with` on a plain 256 B line and on the same line ending in a URL (with no userinfo, with a user alone, with a user and password), and `Fields` scrubbing, clean and with a token. `value-tail` copies and scrubs one of 64 records of a tailed log under the policy hyperi-agent uses, and `value-tail-clone` is the copy. `value-windows` scrubs 9 real Sysmon events from the attack-data source under that policy, each with a `system` and an `event_data` object, and 7 of its 20 `except_fields` paths name a key there. One made-up address sits under `system.user_id`, which `value-windows-all`, with no exceptions, masks. `value-windows-clone` is the copy. `fields-clone` is the copy `fields-secret` pays, and no scrub change touches it, so it shows what a binary's layout alone is worth. A scrub change is measured against main with the two binaries taking turns: instructions at 20,000 iterations, five repeats, then elapsed time, nine repeats after a 45 s warm-up. An always-on change may add 2% to main's instructions on an arm.

`crates/grippo/examples/instr_syslog.rs` reads syslog headers, one arm each: plain RFC 3164 and RFC 5424 with a PRI, the Cisco forms, headers in a Cisco layout with no Cisco evidence, PRI lines with no timestamp, and the no-PRI reader. A header change is measured against main with the two binaries taking turns, instructions at 300,000 iterations, five repeats. Against a reader without the Cisco forms, the default reader takes 4.8% fewer instructions on plain RFC 3164, 1.8% more on lines in a Cisco layout with no evidence and 1.7% more on lines with no timestamp. With `cisco: true` those lines take 7.1% more and the Cisco forms 48% more, because they read forms the other skips, so the Cisco forms are off by default (build host, 7 Dec 2026).

Main at 00fc73c, on the quiet desktop, 2 Dec 2026:

| Arm | Instructions a call | Elapsed, ns a call |
| --- | --- | --- |
| json200-clean | 19,550 | 1,166 |
| json1k-clean | 89,309 | 4,890 |
| json200-secret | 32,595 | 2,557 |
| text-plain | 28,022 | 1,743 |
| fields-clean | 25,305 | 1,676 |
| fields-secret | 39,835 | 3,207 |
| fields-clone | 997 | 68.8 |

`fields-clone` moved between -2.1% and +6.7% in elapsed time across builds of identical code, so elapsed differences of a few points between trees are layout. Gate on instructions.

The bench's `json_log_line` group, unpinned on the build host, median of three runs (1 Dec 2026): a clean 200-byte line takes 2.5 us in place and 2.4 us through `scrub_json_with`, a clean 1 KB line 9.7 us and 10.3 us, and a 200-byte line with a token 4.8 us and 4.6 us. Before the clean path was cut, in place, they took 5.1 us, 30.5 us and 7.9 us.

Each layer rules a value out before its real work:

- The walk reads raw JSON once, checking it as it goes.
- The keyword pass starts at the first keyword a search finds in a value and skips a value with none.
- The text layer reads a value only when it holds `:`, `=`, `?` or `&`, a `b` or `v` with room after it for a bearer token or a rejected header, or a `-` or PowerShell dash that opens a command-line flag. A key there, and a field name with no parent, is spelled only when its letters and digits hold a whole term, so `user` and `receiver` don't pass for `userpw` and `recovery_code`. Text holding a `\b`, `\f`, `\n`, `\r` or `\t` is held only to a term's first three letters and digits (all of `pw`), because that escape decodes to a separator inside a quoted name.
- A PII check runs its pattern only on a value with as many digits and bytes as its shortest match, and the email check only on one with an `@` or `%`.

What's left on a clean line is the walk, each value's bookkeeping and the keyword search, which reads every byte of every value.

### Lines with terminal codes

A text holding a terminal code, or a `\n`, `\r` or `\t` escape inside JSON, reads through one shadow, each colour code dropped and each other code or escape blanked. `text-coloured` (a line as tracing-subscriber writes it in colour) and `text-grep-colour` (a `grep --color=always -H` line) count that, and so does W3's `scrub-coloured`, its `scrub` arm with a coloured level and target opening each message. Whether a text needs a shadow is settled from its first `\` or ESC, which the plain check finds, by one Teddy search for the pairs a blank opens with.

Instructions a call, the release before and this one (26 Dec 2026):

| Arm | Before | Now |
| --- | ---: | ---: |
| text-plain | 25,684 | 14,382 |
| text-json-escaped | 27,624 | 18,808 |
| text-winpath | 29,515 | 20,539 |
| text-coloured | 102,808 | 26,639 |
| text-grep-colour | 81,633 | 26,960 |

A coloured line costs 1.9 times a plain one.

The LogFP census counts come from a Python reading of the checks over 91,518 log lines (committed corpus and loghub). "Pass" means the value passes the check's checksum with no anchor near.

| Member | Census |
| --- | --- |
| `Epoch` | 6,715 seen, 0 pass a check |
| `EpochMs` | 1,112 seen, 74 pass |
| `EpochUs` | 7 seen |
| `EpochNs` | 103 seen |
| `Digest` | 31 of 32 `generic-api-key` finds |
| `SshAlgo` | 22 of 957 email finds |
| `DigitColumns` | the one card find in 91,518 lines, 722 pass |
| `UuidTail` | 158 pass |
| `Int64` | 132 bare runs pass, before the name test |
| `WinSid` | - |
| `Date8` | 0 pass a check |

A Rust test confirms the [Luhn](scrub.md#how-a-find-is-confirmed) rate and each regional-id random-pass rate. `tests/fixtures/scrub/narrowing_fixtures.toml` holds the JSON-number narrowing cases.

With `scrub-phone` on, the phone parser allocates twice on a clean 128-byte line with every feature on.

## Baselines for the foundation placements

The foundation work places typed values and field locations in several crates. Each placement is held to this gate: 5% or less of `instructions:u` on a row that never reads a typed value is always on, the always-on placements together stay within 5% on each such row, and none may make a row lose to its alternative. `cycles:u` and `branch-misses:u` sit beside the instruction count, and where cycles move the other way past their spread, both go in the pull request.

These are the figures every placement is read against: grippo at 07e00bcf (6 Dec 2026) with `instr_w6`, `instr_w7` and `bench_optimised.py` added, on the 32-core build host, the release profile with the CPU flags and fat LTO, no PGO or BOLT. Each workload ran as

```sh
hyperi-ai remote run -- python3 scripts/bench_optimised.py instr_w1 --instructions --control --side --n 50000 --repeats 5 --features format-ndjson,convert,time
```

The `instr_w1` to `instr_w7` examples have since moved into the `instr` bench (see [Whole workloads, in instructions](#whole-workloads-in-instructions)), so that command no longer runs. `cargo bench -p grippo-bench --bench instr -- --default-tool=perf` runs the workloads now, and the figures below stay as they were measured.

`--control` builds the tree twice and reads the second build against the first. The widest change was 0.046%, and 2 of 69 arms moved past a spread of 0.01% to 0.15%, all by under 0.04%. `--side` counts `cycles:u` and `branch-misses:u` of the first build. N grows until an arm runs for 2 s, the figure is the median of 5 repeats, and the spread is the middle half over the median. The host runs other builds, so cycles move more than instructions do. These counts differ from the tables of 2 Dec above, and they are the ones to gate on.

The features each workload was built with: W1 `format-ndjson,convert,time`, W2 `grok,convert,time,expr`, W3 `format-syslog,framing,expr,scrub`, W4 `xml,expr,scrub`, W5 `format-ndjson,convert,time,record`, W6 `format-ndjson,format-msgpack,format-otlp,framing,convert,time,expr`, W7 `format-ndjson,format-syslog,decode-gzip,xml,expr,convert,time`, `instr_scrub` `scrub,record,parse`, `instr_syslog` `format-syslog,parse`.

## Baselines: W1 and W2

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| W1 flat15-count | 12,691 | 4,460 | 2.42% | 1.6 | 0.351 |
| W1 flat15-fields | 19,066 | 8,106 | 2.02% | 6.5 | 0.425 |
| W1 flat15-typed | 42,927 | 26,843 | 9.90% | 57.5 | 0.625 |
| W1 flat15-store | 22,311 | 10,689 | 1.61% | 7.3 | 0.479 |
| W1 flat30-count | 22,672 | 8,414 | 4.00% | 4.6 | 0.371 |
| W1 flat30-fields | 31,918 | 12,575 | 4.25% | 6.3 | 0.394 |
| W1 flat30-typed | 77,536 | 44,666 | 4.85% | 75.2 | 0.576 |
| W1 flat30-store | 39,703 | 19,062 | 1.24% | 11.4 | 0.480 |
| W1 nested15-count | 21,488 | 7,517 | 5.71% | 7.0 | 0.350 |
| W1 nested15-fields | 31,574 | 13,181 | 11.72% | 14.4 | 0.417 |
| W1 nested15-typed | 58,534 | 36,060 | 5.70% | 85.5 | 0.616 |
| W1 nested15-store | 36,267 | 20,253 | 3.82% | 22.3 | 0.558 |
| W2 grok | 5,036 | 2,879 | 3.85% | 4.6 | 0.572 |
| W2 gsub | 7,093 | 4,026 | 15.52% | 10.7 | 0.568 |
| W2 convert | 5,990 | 3,303 | 3.12% | 8.0 | 0.551 |
| W2 date | 7,811 | 4,206 | 9.71% | 5.6 | 0.538 |
| W2 conditions | 9,574 | 4,432 | 2.73% | 6.9 | 0.463 |
| W2 all | 15,364 | 8,101 | 4.46% | 18.8 | 0.527 |

## Baselines: W3, W4 and W5

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| W3 frame | 449 | 286 | 8.50% | 0.8 | 0.638 |
| W3 parse | 5,799 | 3,365 | 5.99% | 2.6 | 0.580 |
| W3 literals | 8,962 | 5,707 | 3.93% | 21.4 | 0.637 |
| W3 has | 18,140 | 8,925 | 1.68% | 31.6 | 0.492 |
| W3 scrub | 62,785 | 39,470 | 10.12% | 142.5 | 0.629 |
| W4 copy | 258 | 221 | 2.67% | 0.3 | 0.858 |
| W4 filters | 101,535 | 46,562 | 0.64% | 100.2 | 0.459 |
| W4 mask | 320,964 | 171,287 | 3.37% | 593.7 | 0.534 |
| W4 scrub | 325,889 | 169,961 | 7.13% | 540.9 | 0.522 |
| W4 all | 747,149 | 395,908 | 2.33% | 1,665.4 | 0.530 |
| W5 numbers-count | 4,832 | 1,936 | 9.98% | 2.7 | 0.401 |
| W5 numbers-typed | 16,084 | 8,895 | 5.01% | 11.2 | 0.553 |
| W5 held-store | 181,822 | 88,771 | 6.02% | 219.4 | 0.488 |

## Baselines: the scrub hot path

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| json200-clean | 19,279 | 7,297 | 1.53% | 2.5 | 0.379 |
| json1k-clean | 90,817 | 30,750 | 2.49% | 24.2 | 0.339 |
| json200-secret | 32,375 | 15,479 | 3.24% | 13.6 | 0.478 |
| text-plain | 23,494 | 8,642 | 7.38% | 5.5 | 0.368 |
| fields-clean | 24,277 | 11,823 | 3.53% | 6.1 | 0.487 |
| fields-secret | 38,754 | 21,970 | 7.52% | 16.3 | 0.567 |
| fields-clone | 995 | 404 | 1.46% | 0.0 | 0.406 |

## W6, binary records

W6 reads a record as a loader and as a filter do, from MessagePack and from OTLP protobuf. The corpus holds neither as records: `msgpack-test-suite` is one JSON file of single-value vectors, and `otlp-examples` is four OTLP/JSON exports. The built-in OTLP schema holds logs alone, so trace and metrics can't be read as protobuf. W6 builds its records at setup:

- `msgpack`: each flat JSON record W1 reads, written as MessagePack with `rmpv`.
- `otlp`: each log record of the OTLP logs and events examples, written as protobuf with its hex ids as bytes, and cut out of its export by the OTLP framer.

Each source runs a `typed` arm, into the loader's typed row from a schema read off the records, and a `fields` arm, into `Fields` and then one numeric filter on an integer column, which takes one of the records.

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| W6 msgpack-typed | 48,351 | 31,600 | 5.91% | 58.1 | 0.654 |
| W6 otlp-typed | 84,253 | 49,197 | 4.27% | 99.7 | 0.584 |

The `fields` arms' counts are on [the release page](success-table.md#whole-workloads).

## W7, the arms the placements add: filters

`firstset-X` is a twelve-filter set whose first filter is true, run as one `ProgramSet`, which runs every filter. `firstloop-X` is the same twelve as separate programs run in order until one takes the record, which is the first-match call the set doesn't have yet. `numeric12-X` is twelve `int(column) >` filters on one integer column as one set, each taking some of the records and not all. `sepN-X` is N of those filters, each its own program, so each reads the column for itself. X is raw JSON, `xml` or `Fields`, the record held outside the loop. On raw JSON and `Fields` the records are the flat ones that share a first field, and on `xml` every Sysmon event, read at `EventID`.

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| firstset-json | 15,702 | 5,698 | 3.28% | 6.4 | 0.363 |
| firstset-xml | 134,418 | 58,446 | 5.78% | 183.0 | 0.435 |
| firstset-fields | 41,772 | 12,535 | 1.72% | 6.6 | 0.300 |
| firstloop-json | 867 | 320 | 9.84% | 0.0 | 0.370 |
| firstloop-xml | 3,026 | 1,395 | 2.31% | 0.8 | 0.461 |
| firstloop-fields | 3,625 | 1,212 | 11.75% | 0.1 | 0.334 |
| numeric12-json | 7,454 | 3,428 | 2.88% | 1.3 | 0.460 |
| numeric12-xml | 11,232 | 5,556 | 6.24% | 2.5 | 0.495 |
| numeric12-fields | 9,785 | 4,566 | 2.78% | 1.5 | 0.467 |
| sep1-json | 2,415 | 985 | 2.36% | 0.1 | 0.408 |
| sep1-xml | 3,089 | 1,325 | 5.80% | 0.8 | 0.429 |
| sep1-fields | 4,030 | 1,336 | 8.58% | 0.1 | 0.331 |
| sep2-json | 4,791 | 1,968 | 7.94% | 1.4 | 0.411 |
| sep2-xml | 6,142 | 2,727 | 3.90% | 3.5 | 0.444 |
| sep2-fields | 8,021 | 2,916 | 18.15% | 2.0 | 0.364 |
| sep4-json | 9,543 | 3,618 | 1.66% | 1.3 | 0.379 |
| sep4-xml | 12,242 | 5,426 | 10.77% | 5.2 | 0.443 |
| sep4-fields | 16,004 | 5,796 | 4.62% | 1.8 | 0.362 |
| sep8-json | 19,047 | 8,030 | 5.74% | 1.9 | 0.422 |
| sep8-xml | 24,445 | 10,962 | 6.42% | 8.5 | 0.448 |
| sep8-fields | 31,970 | 10,854 | 5.03% | 3.1 | 0.339 |

## W7, the arms the placements add: sizes

`big-syslog` is one syslog line repeated to 64 KB, parsed into `Fields`. `gzip-ndjson30` is W1's five `flat30` records, each gzipped, through `gzip > ndjson`. `short-count` and `short-fields` read the corpus's 61 flat JSON lines of 3 to 8 fields, because none runs as short as 64 bytes. Their counts are on [the release page](success-table.md#whole-workloads).

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| big-syslog | 4,684 | 1,968 | 4.51% | 0.3 | 0.420 |
| gzip-ndjson30 | 98,931 | 46,250 | 6.30% | 53.2 | 0.467 |

`compile-routing` compiles one `ProgramSet` from 1,803 distinct `path == "value"` rules of the corpus's JSON records, whose values are 1 to 64 bytes of printable ASCII that needs no escape. The bench stops if the set rejects one. A set reads at most 64 paths, so the paths with the most distinct values are taken first, up to 60 with prefixes counted. On the 632 rules the corpus gave on 10 Dec 2026 it counted 4.79M instructions a compile (23.94M for 5, 32-core build host). `run` hands each arm's iteration back, and Gungraun drops a bench's result after the count stops, so the setup is freed outside it. That took 26,502 instructions (0.11%) off `compile-routing`.

The arms that need what the foundation work adds aren't here: the same calls through plain forms, a stage shared by the consumers of one record, and the threads bench's plain arms. They land with their placements, each with its control.

## Timestamps against the crates

A developer without grippo reads a timestamp with `jiff`, `chrono`, `time`, `speedate` or `httpdate`. `crates/grippo/benches/time_vs_crates.rs` times grippo's readers against them on the sets of stamps listed below. `java_offset` has no crate beside it: it times the Java reader on a pattern no kernel reads, and came after the run below. `crates/grippo/examples/instr_time.rs` counts the instructions. Both columns are from one run on the bench host (26 Dec 2026). The build is the default release build (fat LTO, one codegen unit and `-C target-cpu=x86-64-v3` with PCLMULQDQ from `.cargo/config.toml`), the tuned build of the sections above.

Crate versions are from the lockfile: jiff 1.1.1, chrono 0.4.46 with chrono-tz 0.10.4, time 0.3.55, speedate 0.19.0 and httpdate 1.0.4. Every arm of a set reads one shared slice of stamps in order, a call each. Before anything is timed each arm is held to jiff's instant on every stamp. An arm that reads one differently stops the run. The check is to the nanosecond, with these held to the microsecond: `speedate` on text because it truncates longer fractions, every arm that reads a float, and the crates on `epoch_s_frac`.

- The stamps come from the corpus: 24 a set, 11 for `http_date`, `invalid_http_date` and `rfc2822_named`, and 15 for `java_z`. Twelve of the `java_z` stamps are corpus stamps with `AEST`, `CEST` or `GMT` added, and `epoch_float` is a corpus millisecond epoch over 1,000.
- The `invalid_` sets are corpus stamps with a day no month has, such as 29 Feb 2026 and 31 Nov. Every arm rejects every one, and the figure is the cost of rejecting.
- `epoch_int`, `epoch_float` and the sets named for a unit give each arm the number a record holds. Every arm holds the unit as data, as grippo holds it in its format. `parse_value` tests the format and the unit and builds the instant with jiff's constructor for seconds, milliseconds and microseconds. A float of seconds below 2^33 that is a decimal of up to 6 places is a count of microseconds, and a float of milliseconds with 3 places is a count of thousandths. Reading one is one multiply, one `cvtsd2si` and one divide, and the divide is also the test that the double is that decimal. The size test on the rounded count is the constructor's range test so jiff's folds away. Nanoseconds and `Auto` are read in place the same way. A count none of them settles goes to the count kernel in a call that takes the number. Any other float is printed into a 32-byte buffer or split by the count kernel. The `value_` sets give `parse_value` the text of the stamp as a `Value::Str`. `grippo-reader_value` gives `TimeReader::read_value` the same number. The reader reads its first format once, when it is built. So a count reaches the count kernel with no format to test and no list to walk. `grippo-reader_typed` gives the number itself to the reader's typed entry, `read_number`.
- The `held_` sets give every arm the same `&Value` out of one `&[&Value]` slice so no arm's call can see the value's kind. `held_mixed` alternates an integer and a float. Each crate's arm reads an integer as its integer arms do and a float as its float arms do.
- `epoch_s_frac` gives each arm the text of a count of seconds with a fraction. The crates parse it to an `f64` and round to the microsecond. grippo reads the whole part and the fraction as digit words, which is exact to the nanosecond.
- A typed count arm tests the unit in grippo's order: seconds, then milliseconds, then microseconds. The `epoch_int_auto` arms of every crate size the count as `Auto` does and then read it in the unit its size implies so no arm of a row does less than another.
- Every `epoch_float` arm rounds the float to the microsecond, as a developer writes it. grippo reads the exact decimal the float prints and tests that the double is that decimal, which no other arm does.
- `speedate` has a fixed grammar so it has an arm only where the text fits. Its default rejects a fraction past 6 digits, which 6 of the 24 `iso_offset` stamps and 11 of the 24 `iso_z` stamps have so its arm truncates.
- `chrono` runs its format items built once, beside `parse_from_str`, and `time` runs its format description built once. Sets with a record zone add `chrono-tz`.
- Each instruction count runs in its own process, which builds only its own set's stamps so an arm that allocates counts the same whatever other sets exist.

<details>
<summary>The sets and how grippo reads each</summary>

| Set | Stamps | grippo reader |
| --- | --- | --- |
| iso_offset | 24 | Iso(IsoProfile::GROK) |
| iso_z | 24 | Iso(IsoProfile::GROK) |
| ymd_hms_utc | 24 | Java pattern, and the strptime Jiff dialect |
| ymd_hms_sydney | 24 | Java pattern with TimeDefaults.zone Australia/Sydney, and the strptime Jiff dialect |
| syslog_noyear | 24 | TimeFormat::Syslog, and the Java pattern `MMM [ ]d HH:mm:ss`, with TimeDefaults.year |
| clf | 24 | TimeFormat::HttpDate, and the strptime Jiff dialect |
| http_date | 11 | TimeFormat::Rfc2822, on the IMF-fixdate text an HTTP header carries |
| epoch_s | 24 | TimeFormat::Epoch(EpochUnit::Seconds) |
| epoch_ms | 24 | TimeFormat::Epoch(EpochUnit::Millis) |
| splunk_n | 24 | strptime PercentN dialect, `%Y-%m-%dT%H:%M:%S.%3NZ` |
| java_z | 15 | Java pattern `yyyy-MM-dd HH:mm:ss z` |
| java_offset | 24 | Java pattern `yyyy-MM-dd'T'HH:mm:ss[.SSSSSSSSS]XXX` |
| zone_rotating | 24 | Java pattern, a TimeDefaults.zone built for each record from TimeZone::get or TimeZone::fixed |
| zone_ignored | 24 | Iso(IsoProfile::GROK), a TimeDefaults.zone built for each record that the offset in the text overrides |
| any_after_3 | 24 | parse_any over four Java patterns, the fourth reads the text |
| epoch_int | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int |
| epoch_float | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Float |
| epoch_s_frac | 24 | parse, TimeFormat::Epoch(EpochUnit::Seconds) on the text of a count with a fraction |
| epoch_int_ms | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Int |
| epoch_int_us | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Micros) on a Value::Int |
| epoch_int_ns | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Nanos) on a Value::Int |
| epoch_int_auto | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Auto) on a Value::Int of milliseconds |
| epoch_uint_s | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::UInt |
| epoch_uint_ms | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::UInt |
| epoch_float_ms | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Float |
| epoch_float_neg | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a negative Value::Float |
| value_iso | 24 | parse_value, Iso(IsoProfile::GROK) on a Value::Str |
| value_epoch | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Str of digits |
| held_int | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int a record holds |
| held_int_ms | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Int a record holds |
| held_int_us | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Micros) on a Value::Int a record holds |
| held_int_ns | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Nanos) on a Value::Int a record holds |
| held_int_auto | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Auto) on a Value::Int of milliseconds a record holds |
| held_float | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Float a record holds |
| held_mixed | 24 | parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int and a Value::Float in turn a record holds |
| invalid_iso | 24 | Iso(IsoProfile::GROK) |
| invalid_form_iso | 24 | Iso(IsoProfile::GROK) on CLF stamps |
| invalid_ymd_hms | 24 | Java pattern |
| invalid_syslog | 24 | TimeFormat::Syslog, and the Java pattern |
| invalid_clf | 24 | TimeFormat::HttpDate |
| invalid_http_date | 11 | TimeFormat::Rfc2822 |
| epoch_text_auto | 24 | parse, TimeFormat::Epoch(EpochUnit::Auto) on the digits of a count of milliseconds |
| iso_grok_tail | 24 | Iso(IsoProfile::GROK) on a comma fraction, a `+hhmm` offset and no seconds in turn |
| rfc2822_named | 11 | TimeFormat::Rfc2822 on an obsolete zone name or a military letter |
| zone_named_text | 24 | Java pattern `yyyy-MM-dd HH:mm:ss VV`, an IANA zone in the text |
| zone_rotating_wide | 24 | The same pattern with 40 zones in turn, and a TimeReader batch given each as the record's zone |
| syslog_noyear_nearest | 24 | TimeFormat::Syslog with no year, the nearest to a TimeDefaults.now of 2026-07-01 |
| any_first | 24 | parse_any over three Java patterns, the first reads the text |

</details>

<details>
<summary>Every set and arm: instructions and ns</summary>

| Set | Arm | Instructions | ns | Fewest instructions |
| --- | --- | --- | --- | --- |
| iso_offset | grippo-iso-grok | 340 | 19.0 | yes |
| | jiff-1.1.1-timestamp | 730 | 35.3 | |
| | chrono-0.4.46-rfc3339 | 533 | 29.6 | |
| | time-0.3.55-rfc3339 | 442 | 24.0 | |
| | speedate-0.19.0 | 525 | 27.9 | |
| iso_z | grippo-iso-grok | 318 | 17.8 | yes |
| | jiff-1.1.1-timestamp | 678 | 34.0 | |
| | chrono-0.4.46-rfc3339 | 483 | 28.5 | |
| | time-0.3.55-rfc3339 | 407 | 21.9 | |
| | speedate-0.19.0 | 464 | 24.7 | |
| ymd_hms_utc | grippo-java | 244 | 12.4 | yes |
| | grippo-strptime-jiff | 244 | 12.3 | yes |
| | jiff-1.1.1-strtime | 1,221 | 65.4 | |
| | chrono-0.4.46-parse_from_str | 2,448 | 190 | |
| | chrono-0.4.46-items | 1,364 | 88.0 | |
| | time-0.3.55-description | 1,278 | 80.5 | |
| | speedate-0.19.0 | 369 | 21.1 | |
| ymd_hms_sydney | grippo-java | 506 | 31.6 | yes |
| | grippo-strptime-jiff | 506 | 32.8 | yes |
| | jiff-1.1.1-strtime | 1,376 | 89.7 | |
| | chrono-0.4.46-parse_from_str+chrono-tz-0.10.4 | 2,847 | 221 | |
| | chrono-0.4.46-items+chrono-tz-0.10.4 | 1,763 | 123 | |
| syslog_noyear | grippo-syslog | 224 | 12.7 | yes |
| | grippo-java | 238 | 13.3 | |
| | jiff-1.1.1-strtime | 1,004 | 56.6 | |
| | chrono-0.4.46-items | 1,182 | 84.3 | |
| clf | grippo-clf | 251 | 15.8 | yes |
| | grippo-strptime-jiff | 265 | 15.7 | |
| | jiff-1.1.1-strtime | 1,435 | 81.7 | |
| | chrono-0.4.46-parse_from_str | 2,931 | 241 | |
| | chrono-0.4.46-items | 1,646 | 118 | |
| | time-0.3.55-description | 1,671 | 113 | |
| http_date | grippo-rfc2822 | 302 | 17.4 | yes |
| | grippo-reader | 438 | 32.2 | |
| | jiff-1.1.1-rfc2822 | 656 | 31.8 | |
| | chrono-0.4.46-rfc2822 | 1,586 | 106 | |
| | time-0.3.55-rfc2822 | 600 | 32.3 | |
| | httpdate-1.0.4 | 762 | 44.8 | |
| epoch_s | grippo-epoch | 147 | 8.7 | yes |
| | jiff-1.1.1-epoch | 180 | 9.7 | |
| | chrono-0.4.46-from_timestamp | 287 | 19.5 | |
| | time-0.3.55-epoch | 301 | 23.1 | |
| | speedate-0.19.0 | 489 | 31.9 | |
| epoch_ms | grippo-epoch | 156 | 8.9 | yes |
| | jiff-1.1.1-epoch | 223 | 13.4 | |
| | chrono-0.4.46-from_timestamp | 337 | 24.3 | |
| | time-0.3.55-epoch | 395 | 32.8 | |
| | speedate-0.19.0 | 527 | 38.8 | |
| splunk_n | grippo-percent-n | 331 | 18.1 | yes |
| | jiff-1.1.1-strtime | 1,578 | 90.4 | |
| | chrono-0.4.46-parse_from_str | 2,792 | 214 | |
| | chrono-0.4.46-items | 1,502 | 95.0 | |
| | time-0.3.55-description | 1,481 | 93.3 | |
| | speedate-0.19.0 | 458 | 25.0 | |
| java_z | grippo-java | 432 | 23.0 | yes |
| zone_rotating | grippo-java | 705 | 55.6 | yes |
| | jiff-1.1.1-strtime | 1,600 | 110 | |
| | chrono-0.4.46-parse_from_str+chrono-tz-0.10.4 | 2,984 | 237 | |
| zone_ignored | grippo-iso-grok | 621 | 46.3 | yes |
| | jiff-1.1.1-timestamp | 1,008 | 60.9 | |
| | chrono-0.4.46-rfc3339+chrono-tz-0.10.4 | 791 | 46.9 | |
| any_after_3 | grippo-parse_any | 1,334 | 66.5 | yes |
| | jiff-1.1.1-strtime | 3,291 | 354 | |
| | chrono-0.4.46-parse_from_str | 4,196 | 346 | |
| | time-0.3.55-description | 2,349 | 153 | |
| epoch_int | grippo-parse_value | 70.0 | 4.1 | |
| | grippo-reader_value | 69.0 | 5.0 | |
| | grippo-parse_value-abort | 69.0 | 4.4 | |
| | grippo-reader_value-abort | 67.0 | 5.2 | |
| | grippo-reader_typed | 68.0 | 5.2 | |
| | jiff-1.1.1-epoch | 66.0 | 5.0 | yes |
| | chrono-0.4.46-from_timestamp | 179 | 11.9 | |
| | time-0.3.55-epoch | 193 | 13.2 | |
| | speedate-0.19.0 | 319 | 19.7 | |
| epoch_float | grippo-parse_value | 89.0 | 5.2 | |
| | grippo-reader_value | 88.0 | 6.2 | |
| | grippo-parse_value-abort | 87.0 | 5.9 | |
| | grippo-reader_value-abort | 84.0 | 4.9 | |
| | grippo-reader_typed | 84.0 | 5.1 | yes |
| | jiff-1.1.1-epoch | 88.0 | 5.5 | |
| | chrono-0.4.46-from_timestamp | 195 | 17.4 | |
| | time-0.3.55-epoch | 243 | 20.2 | |
| | speedate-0.19.0 | 337 | 28.4 | |
| epoch_s_frac | grippo-epoch | 238 | 13.3 | yes |
| | jiff-1.1.1-epoch | 252 | 17.0 | |
| | chrono-0.4.46-from_timestamp | 358 | 28.7 | |
| | time-0.3.55-epoch | 400 | 35.3 | |
| epoch_int_ms | grippo-parse_value | 83.0 | 5.2 | |
| | grippo-reader_value | 80.0 | 5.1 | |
| | grippo-parse_value-abort | 82.0 | 5.4 | |
| | grippo-reader_value-abort | 78.0 | 5.2 | |
| | grippo-reader_typed | 79.0 | 5.1 | yes |
| | jiff-1.1.1-epoch | 79.0 | 5.0 | yes |
| | chrono-0.4.46-from_timestamp | 197 | 14.2 | |
| | time-0.3.55-epoch | 257 | 18.9 | |
| | speedate-0.19.0 | 330 | 22.5 | |
| epoch_int_us | grippo-parse_value | 85.0 | 4.8 | |
| | grippo-reader_value | 79.0 | 4.9 | |
| | grippo-parse_value-abort | 84.0 | 5.2 | |
| | grippo-reader_value-abort | 77.0 | 4.9 | |
| | grippo-reader_typed | 78.0 | 4.9 | yes |
| | jiff-1.1.1-epoch | 81.0 | 4.6 | |
| | chrono-0.4.46-from_timestamp | 193 | 13.6 | |
| | time-0.3.55-epoch | 260 | 18.8 | |
| | speedate-0.19.0 | 331 | 22.3 | |
| epoch_int_ns | grippo-parse_value | 86.0 | 5.2 | |
| | grippo-reader_value | 76.0 | 4.9 | |
| | grippo-parse_value-abort | 85.0 | 5.6 | |
| | grippo-reader_value-abort | 74.0 | 5.0 | |
| | grippo-reader_typed | 75.0 | 5.1 | yes |
| | jiff-1.1.1-epoch | 75.0 | 4.7 | yes |
| | chrono-0.4.46-from_timestamp | 191 | 13.5 | |
| | time-0.3.55-epoch | 209 | 15.1 | |
| | speedate-0.19.0 | 332 | 22.5 | |
| epoch_int_auto | grippo-parse_value | 101 | 6.3 | |
| | grippo-reader_value | 90.0 | 5.6 | |
| | grippo-parse_value-abort | 103 | 6.5 | |
| | grippo-reader_value-abort | 88.0 | 6.0 | |
| | grippo-reader_typed | 89.0 | 6.0 | |
| | jiff-1.1.1-epoch | 85.0 | 5.0 | yes |
| | chrono-0.4.46-from_timestamp | 211 | 14.1 | |
| | time-0.3.55-epoch | 271 | 19.2 | |
| | speedate-0.19.0 | 337 | 23.2 | |
| epoch_uint_s | grippo-parse_value | 69.0 | 4.5 | |
| | grippo-reader_value | 71.0 | 5.1 | |
| | grippo-parse_value-abort | 67.0 | 4.4 | |
| | grippo-reader_value-abort | 67.0 | 4.8 | |
| | grippo-reader_typed | 67.0 | 5.1 | |
| | jiff-1.1.1-epoch | 66.0 | 4.8 | yes |
| | chrono-0.4.46-from_timestamp | 179 | 11.9 | |
| | time-0.3.55-epoch | 193 | 13.4 | |
| | speedate-0.19.0 | 319 | 19.9 | |
| epoch_uint_ms | grippo-parse_value | 80.0 | 5.5 | |
| | grippo-reader_value | 79.0 | 5.3 | |
| | grippo-parse_value-abort | 78.0 | 5.2 | |
| | grippo-reader_value-abort | 76.0 | 5.3 | |
| | grippo-reader_typed | 76.0 | 5.2 | yes |
| | jiff-1.1.1-epoch | 79.0 | 4.8 | |
| | chrono-0.4.46-from_timestamp | 197 | 14.0 | |
| | time-0.3.55-epoch | 257 | 19.2 | |
| | speedate-0.19.0 | 330 | 22.9 | |
| epoch_float_ms | grippo-parse_value | 91.0 | 5.7 | |
| | grippo-reader_value | 90.0 | 5.9 | |
| | grippo-parse_value-abort | 89.0 | 6.1 | |
| | grippo-reader_value-abort | 86.0 | 5.2 | |
| | grippo-reader_typed | 86.0 | 5.3 | yes |
| | jiff-1.1.1-epoch | 91.0 | 5.6 | |
| | chrono-0.4.46-from_timestamp | 198 | 17.4 | |
| | time-0.3.55-epoch | 246 | 20.1 | |
| | speedate-0.19.0 | 340 | 28.2 | |
| epoch_float_neg | grippo-parse_value | 89.0 | 5.2 | |
| | grippo-reader_value | 88.0 | 6.2 | |
| | grippo-parse_value-abort | 87.0 | 5.7 | |
| | grippo-reader_value-abort | 84.0 | 4.9 | |
| | grippo-reader_typed | 84.0 | 4.9 | yes |
| | jiff-1.1.1-epoch | 88.0 | 5.4 | |
| | chrono-0.4.46-from_timestamp | 195 | 17.4 | |
| | time-0.3.55-epoch | 251 | 21.3 | |
| | speedate-0.19.0 | 334 | 27.9 | |
| value_iso | grippo-parse_value | 384 | 20.3 | yes |
| | jiff-1.1.1-timestamp | 730 | 35.4 | |
| | chrono-0.4.46-rfc3339 | 533 | 30.1 | |
| | time-0.3.55-rfc3339 | 442 | 23.6 | |
| | speedate-0.19.0 | 525 | 27.8 | |
| value_epoch | grippo-parse_value | 121 | 6.9 | yes |
| | grippo-reader_value | 124 | 7.1 | |
| | jiff-1.1.1-epoch | 180 | 9.7 | |
| | chrono-0.4.46-from_timestamp | 287 | 19.4 | |
| | time-0.3.55-epoch | 301 | 22.3 | |
| | speedate-0.19.0 | 489 | 31.9 | |
| held_int | grippo-parse_value | 73.0 | 4.3 | |
| | grippo-reader_value | 74.0 | 5.1 | |
| | jiff-1.1.1-epoch | 69.0 | 4.6 | yes |
| | chrono-0.4.46-from_timestamp | 182 | 12.8 | |
| | time-0.3.55-epoch | 196 | 13.8 | |
| | speedate-0.19.0 | 322 | 20.8 | |
| held_int_ms | grippo-parse_value | 86.0 | 5.1 | |
| | grippo-reader_value | 85.0 | 5.5 | |
| | jiff-1.1.1-epoch | 82.0 | 5.0 | yes |
| | chrono-0.4.46-from_timestamp | 200 | 14.7 | |
| | time-0.3.55-epoch | 260 | 20.0 | |
| | speedate-0.19.0 | 333 | 23.4 | |
| held_int_us | grippo-parse_value | 88.0 | 4.9 | |
| | grippo-reader_value | 84.0 | 5.1 | yes |
| | jiff-1.1.1-epoch | 84.0 | 4.8 | yes |
| | chrono-0.4.46-from_timestamp | 196 | 14.3 | |
| | time-0.3.55-epoch | 263 | 19.9 | |
| | speedate-0.19.0 | 334 | 23.4 | |
| held_int_ns | grippo-parse_value | 90.0 | 5.6 | |
| | grippo-reader_value | 81.0 | 5.4 | |
| | jiff-1.1.1-epoch | 78.0 | 4.4 | yes |
| | chrono-0.4.46-from_timestamp | 194 | 14.6 | |
| | time-0.3.55-epoch | 212 | 16.4 | |
| | speedate-0.19.0 | 335 | 23.9 | |
| held_int_auto | grippo-parse_value | 104 | 6.3 | |
| | grippo-reader_value | 95.0 | 6.2 | |
| | jiff-1.1.1-epoch | 88.0 | 4.9 | yes |
| | chrono-0.4.46-from_timestamp | 213 | 14.7 | |
| | time-0.3.55-epoch | 273 | 20.4 | |
| | speedate-0.19.0 | 340 | 24.2 | |
| held_float | grippo-parse_value | 100 | 5.7 | |
| | grippo-reader_value | 97.0 | 6.5 | |
| | jiff-1.1.1-epoch | 91.0 | 5.8 | yes |
| | chrono-0.4.46-from_timestamp | 198 | 18.3 | |
| | time-0.3.55-epoch | 245 | 21.0 | |
| | speedate-0.19.0 | 340 | 30.0 | |
| held_mixed | grippo-parse_value | 86.5 | 5.1 | |
| | grippo-reader_value | 85.5 | 5.8 | |
| | jiff-1.1.1-epoch | 82.5 | 5.9 | yes |
| | chrono-0.4.46-from_timestamp | 200 | 15.7 | |
| | time-0.3.55-epoch | 224 | 18.0 | |
| | speedate-0.19.0 | 329 | 25.1 | |
| epoch_text_auto | grippo-parse | 162 | 9.1 | yes |
| | jiff-1.1.1-epoch | 251 | 14.6 | |
| | chrono-0.4.46-from_timestamp | 368 | 26.1 | |
| | time-0.3.55-epoch | 428 | 34.2 | |
| | speedate-0.19.0 | 501 | 39.0 | |
| invalid_iso | grippo-iso-grok | 134 | 7.6 | yes |
| | jiff-1.1.1-timestamp | 492 | 59.2 | |
| | chrono-0.4.46-rfc3339 | 171 | 9.1 | |
| | time-0.3.55-rfc3339 | 343 | 19.0 | |
| | speedate-0.19.0 | 232 | 12.2 | |
| invalid_ymd_hms | grippo-java | 181 | 9.9 | yes |
| | grippo-strptime-jiff | 181 | 9.7 | yes |
| | jiff-1.1.1-strtime | 1,585 | 155 | |
| | chrono-0.4.46-parse_from_str | 2,247 | 173 | |
| | chrono-0.4.46-items | 1,163 | 81.5 | |
| | time-0.3.55-description | 1,229 | 76.0 | |
| | speedate-0.19.0 | 232 | 12.6 | |
| invalid_syslog | grippo-syslog | 182 | 11.9 | yes |
| | grippo-java | 196 | 12.8 | |
| | jiff-1.1.1-strtime | 1,402 | 143 | |
| | chrono-0.4.46-items | 987 | 68.0 | |
| invalid_clf | grippo-clf | 204 | 11.2 | yes |
| | grippo-strptime-jiff | 218 | 11.9 | |
| | jiff-1.1.1-strtime | 2,004 | 203 | |
| | chrono-0.4.46-parse_from_str | 2,667 | 214 | |
| | chrono-0.4.46-items | 1,379 | 95.8 | |
| | time-0.3.55-description | 1,556 | 100 | |
| invalid_http_date | grippo-rfc2822 | 223 | 14.0 | yes |
| | grippo-reader | 359 | 19.9 | |
| | jiff-1.1.1-rfc2822 | 955 | 100 | |
| | chrono-0.4.46-rfc2822 | 1,323 | 89.8 | |
| | time-0.3.55-rfc2822 | 500 | 27.1 | |
| | httpdate-1.0.4 | 624 | 38.4 | |
| iso_grok_tail | grippo-iso-grok | 345 | 18.6 | yes |
| | jiff-1.1.1-timestamp | 591 | 29.8 | |
| rfc2822_named | grippo-rfc2822 | 299 | 17.2 | yes |
| | jiff-1.1.1-rfc2822 | 642 | 31.9 | |
| zone_named_text | grippo-java | 2,556 | 157 | yes |
| | jiff-1.1.1-strtime | 2,593 | 229 | |
| zone_rotating_wide | grippo-java | 2,530 | 150 | |
| | grippo-reader | 1,334 | 88.9 | yes |
| | jiff-1.1.1-strtime | 2,669 | 232 | |
| syslog_noyear_nearest | grippo-syslog | 877 | | yes |
| any_first | grippo-parse_any | 270 | 13.3 | yes |
| invalid_form_iso | grippo-iso-grok | 65.0 | 4.6 | yes |
| | jiff-1.1.1-timestamp | 392 | 57.0 | |
| | chrono-0.4.46-rfc3339 | 89.0 | 6.0 | |
| | time-0.3.55-rfc3339 | 103 | 5.6 | |
| | speedate-0.19.0 | 140 | 9.3 | |

</details>

- A row is the median of 5 repeats of `scripts/bench_vs_crates.py`, pinned to one P-core after a 45 s warm-up. Instructions are `instructions:u` as a slope over iterations, and ns comes from the same runs, so read a gap under 5% in ns as a tie. The count of `syslog_noyear_nearest` is [the release run's](data/release-speed.tsv).
- grippo's quickest reader takes the fewest instructions on 32 of the 44 sets with an alternative and ties on 3. An `-abort` arm reads as a `panic = "abort"` build does and isn't marked or counted. The widest leads are `invalid_clf` (204 against 1,379), `clf` (251 against 1,435) and `invalid_syslog` (182 against 987).
- jiff takes fewer on the other 9, by 1 to 7 instructions of 66 to 91. All are counts that are already numbers: `epoch_int`, `epoch_uint_s`, `epoch_int_auto` and six of the seven held sets. See [where alternatives win](performance.md#where-alternatives-win).
- By time grippo is quicker on 33 sets and within 5% on 7. jiff is quicker on `epoch_uint_ms` (4.8 ns against 5.2), `epoch_int_auto` (5.0 against 5.6), `held_int_ns` (4.4 against 5.4) and `held_int_auto` (4.9 against 6.2). The widest grippo leads are `invalid_clf` (11 against 96 ns), `invalid_syslog` (12 against 68) and `clf` (16 against 82).
- `grippo-reader_typed` builds no `Value`, so it takes fewer instructions than `grippo-reader_value` on every count row.

Not run: the portable build and arm64.

## Where alternatives win, case by case

The [short list](performance.md#where-alternatives-win) is on the performance page. These are the counts behind most of it.

[Real logs](performance.md#the-logs)

- A filter of three terms over 3,582 Suricata events takes 205 ns an event against 188 for sonic-rs reads that stop at the first false term, and 2,981 instructions against 2,464. The same reads in one `get_many` take 288 ns. Over 2,737 honeypot sessions grippo is 1.2 times faster than the reads that stop and 1.8 times faster than `get_many`.
- A line split one record a call takes 179 instructions against 132 for a `memchr` loop, and 13 ns against 15. In chunks of 320 lines grippo is 1.4 times faster on 1.4 times fewer instructions.
- 14 published regexes that the engine runs take the regex crate's time in the middle case. The worst, `path` over one server's web lines (`zenodo-20001206-y`), takes 1.24 times its time and 1.21 times its instructions.
- The two CRS lists of file names take 2.0 to 2.1 times the regex crate's instructions over web lines and 1.01 to 1.05 times its time.
- logalize's list of warning words, in 210 of 18,996 syslog lines, takes 1.07 times the time of aho-corasick with its match kind set to leftmost-first, on 1.08 times fewer instructions.
- `%{CISCOFW106023}` unanchored takes 1.05 times the grok crate's time on a line it matches, on 1.8 times fewer instructions. `^%{CISCOFW106023}$` runs 5.7 times faster than the grok crate.
- CrowdSec's 16 sshd patterns take 790 ns a line on the 540 lines of SecRepo's log one of them takes, against 635 for a regex a pattern and 705 for a `RegexSet` first, on 1.3 and 1.4 times fewer instructions. The other two servers' logs run 1.9 to 6.0 times faster than either.

Regexes and word lists

- A PCRE-style comma-list regex built and run on one line takes 0.7% more instructions than the regex crate ([building on demand](#building-on-demand)).
- A lazy PCRE-dialect pattern ending in `$` takes 2.5% more than the regex crate, 976 instructions against 952 (`x-pcre-line-end-lazy-for`).
- Counting the captures of a pattern that can match empty text takes 7% more instructions than the regex crate (`x-empty-captures-count`).
- A [chain](strmatch.md#chains) takes more than the regex crate through `grippo::regex` where its run meets a character of three bytes or more that its class may not hold, where its starts keep failing on a short text, and in `is_match` on letters past ASCII. For the figures, see [what costs more](regex.md#what-costs-more).
- `find-iter-set-32-regex-tier` takes 14,834 instructions against 14,765 for the regex crate.
- A `StrMatcher` on a pattern the regex engine runs takes about 30 instructions more a `find` than the regex crate and 17 more an `is_match`, to pick its plan and engine. It shows on a short search: `^\d+\.\d+\.\d+\.\d+ .* \d+$` takes 341 instructions an access log line against 312, and `(?:Mozilla|Opera)/\d\.\d+ .*(?:Windows|Linux)` 1,410 against 1,380.
- [`grippo::regex`](regex.md#what-costs-more) on a pattern the regex engine runs takes more instructions than the regex crate, for the pick between a plan and the engine at each call. The medians over texts of 0 to 256 bytes, with a match and without:
  - `find` 2.0% and 2.1%, `find_iter` 1.6% and 6.0%, `split` 1.2% and 2.5%.
  - `captures` 5.9% and 7.8%, `captures_iter` 3.5% and 9.1%.
  - `replace_all` 3.1% on a text with no match, and 4.7% there when the replacement has groups.
- `grippo::regex` on a set of literals takes up to 3.6% more through `find_iter` where the text has no match and 3.4% more through `captures` where it has one. Compiling a tiny pattern such as `x*` takes up to 2% more.

Grok

- A short job over lines only the regex can read takes more instructions than the regex crate. `cold-5424-stray` builds `^%{SYSLOG5424LINE}$` and reads 64 lines that end in a byte that isn't UTF-8. It takes 6.79M instructions against 5.40M for the regex crate, down from 40.4M when the needs tables built on the 33rd line.
- The rest is the regex's own DFA. The count jumps 4.1M between 16 and 32 lines where it buys it, and each line before that takes about 56K against about 35K after. The same lines in a loop (`rfc5424-stray`) take 34,521 instructions a line against 34,378. Buying the lazy DFA before the dense one left the count within 0.1% from 8 to 20,000 lines.

Formats and streams

- One record at a time through `frame_each`, grippo takes about 1.3 to 1.4 times the instructions of a hand-written LF, NUL or checked octet-counting loop, and about 1.5 times a MessagePack marker walk. NDJSON lines, one a call, take 1.8 times a `memchr` loop's instructions and 1.5 times its time. The cap, `\r` and byte order mark checks cost about 6 instructions a call. Most of the rest is finding the plan's kernel and the state on entry, about 35 a call, and MessagePack running its general scanner. In chunks of 320 records grippo ties or wins.
- NDJSON lines, 320 a call, take 1.18 times the instructions of a hand-written `memchr` loop that sums their lengths through `frame`, which fills a `Vec`, and 1.03 times a `memchr` loop that fills a `Vec` too. Through `frame_each` they take 0.98 times. On x86_64 long lines are searched 256 bytes a test, and four lines under 256 bytes in a row move the rest to a 64-byte mask. aarch64 masks every line 64 bytes a block.
- On arm64, the LF split takes about 1.2 times the instructions of a hand-written `memchr` loop, on short syslog lines and on NDJSON lines alike. NEON has no movemask, so each 64-byte block's mask takes pairwise adds.
- A JSON text sequence takes 6.5 to 7.7 times the instructions of a `memchr` split at RS, which doesn't find where each value ends.
- A CSV file of records of about 9 bytes takes up to 1.1 times the csv crate's cycles.
- `Fields::write_json` takes about 1.8 times the instructions of `serde_json::to_string` over a tree on whole XML documents, 0.7 to 1.0 times on the other sets, and 1.0 to 1.9 times sonic-rs's. Reading NDJSON and writing it takes about 1.1 to 1.8 times a sonic-rs round trip and 0.5 to 0.6 times serde_json's.

CEL

- `eval` and `outcomes` read every field a filter names before they test one, since they tell false from an error. On a wide record a filter of several terms can then take more instructions than hand-written sonic-rs reads that stop at the first false term. Of our two sets of test records, the endpoint ones lose and the Filebeat ones win. `matches` stops as those reads do and is ahead of them on both ([the figures](#techniques)).
- Against a `ProgramSet` of 986 rules, hand-written code that looks up the first field and stops at a hit takes less than `matching` on the two records where that field hits, and less than `first` on the one where it also comes first. Reading both fields in one `get_many` pass takes less on a record with a raw control byte in a string before them. The set takes less on every other record we count.
- A `ProgramSet` of 986 rules built and asked once takes 5.0M instructions, against 1.2M for two `HashMap`s built by hand from the same text.

Scrubbing

- Building `Scrubber::bundled()` and scrubbing one line takes 412M instructions, against 43M for a hand-written literal gate over the same rules and 244M for a `RegexSet` over them. Neither hand arm checks an entropy floor, an allowlist or PII.

JSON keys

- `KeyIndex::read` of a 185-member record takes 36,807 instructions, 7.6 times the 4,820 of two `memmem` passes for a `_` key and a `\u`, and 21% under a sonic-rs `skip` (46,536). About 200 instructions a member are left, half in the member loop. See [the rows and what is left](#json-keys-against-a-prefilter).

Timestamps

- `parse_value` takes about 6% more instructions than jiff on an integer epoch and 1% more on a float.

The Python binding

- `LiteralSet` takes 2% to 7% more instructions than the aho-corasick build it replaced when it folds case or checks word boundaries, and 3.5% more at 300 literals. Plain sets of 4 and 64 literals take 14% and 36% fewer. The iterator around the scan is the likely cost.
- Against Python's standard library, one ISO 8601 time takes 1.9 times as long as `datetime.fromisoformat`, and splitting a stream 1.2 to 1.7 times as long as `readlines`. Each time includes the call into Rust and building the result object. A batch of CSV lines takes 1.2 times as long as one `csv.reader` over all of them.
- A CEL filter on a dict takes 1.1 to 1.5 times the instructions of a Python function that tests the same fields, [counted from one field to 16](python.md#a-cel-filter-on-a-dict). Each field is one lookup in CPython's dict on both sides, and the call into Rust comes on top. On the raw record it runs 14 to 80 times faster than `json.loads` and that condition. The full table is on [the Python page](python.md#how-fast).

Elapsed time can rank differently from instructions on short inputs. See [elapsed time on a quiet host](#elapsed-time-on-a-quiet-host).

## Metrics

With the `metrics` feature, `grippo_parse_tier_total{parser, tier}` counts each record a grok parser handled, by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. A pattern you expected to be native that shows up under `regex` is the one to look at: `Grok::explain` says why it stayed on the regex and what rewrite would lower it.

On a pattern with native steps, `GrokBuilder::shadow(n)` runs every `n`th line on the regex as well. `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which should never happen, or where the regex ran out of backtracks. Each sampled line is also timed both ways, and while the steps take more than twice the regex's time, averaged over 16 samples or more, the parser runs the regex first. `Parser::cost` leaves out a line that hands over to the regex, and the shadow times it.

See [the parse driver](parse.md) for its counters and [`strmatch`](strmatch.md) for the matcher's.
