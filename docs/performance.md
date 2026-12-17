# Performance

How grippo gets its speed, and the numbers behind it. There are four layers to the benches:

- The [README](../README.md#how-fast) has the headline: five rows, each a job against what you'd use without grippo.
- This page has [one row a job](#how-fast), then the hows and whys.
- [benchmarks.md](benchmarks.md) has every row, how it was run, and the decision it drove. It's long on purpose.
- [success-table.md](success-table.md) has every row of 0.5.0 against 0.4.0.

## How fast

Used to run this on regex, grok or a format crate? grippo does the same job on less CPU. Averages, against what you'd otherwise use:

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

N is the geometric mean, the fair average for ratios, of the other code's instructions over grippo's across a job's rows.

Counted on a bench host (an Intel Core i7-1255U, one core pinned), release build with fat LTO, `x86-64-v3` and PCLMULQDQ, no PGO or BOLT, 5 repeats, 17 Dec 2026, revision 937ba5777. [Gates, and where grippo still loses](#gates-and-where-grippo-still-loses) has where grippo still loses, the how and why are below, and [benchmarks.md](benchmarks.md#against-what-youd-otherwise-use-job-by-job) has the method and every row.

## 0.5.0 against 0.4.0

**0.5.0 is faster than 0.4.0 on 809 of 1,782 rows, within 2% on 902 and slower by more than 2% on 71. 52 rows still lose to the alternative a developer would use.**

Both trees were built the same way in one directory on the bench host (release profile, `tcache_count=4096`, one fast core pinned) and read as `instructions:u` an iteration. W1 to W7 CPU time is a second, pinned pass after a 45 s warm-up. The 0.4.0 side is the v0.4.0 tree with the 0.5.0 bench sources ported onto it. [success-table.md](success-table.md) has every row with its tier and verdict. 406 rows have no 0.4.0 figure (new in 0.5.0, or the 0.4.0 arm can't run) and 115 `instr_time` arms have no 0.5.0 one because their crate versions changed. The d set bench isn't in the 0.5.0 tree, so it has no rows.

### By source

Before is 0.4.0 and after is 0.5.0. A row counts as moved past 2%. The `vs_crates` rows include the alternatives' own arms, and the seven `W*/control` rows are the harness with no work in it.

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

71 rows are more than 2% slower in instructions. 14 are the harness control and the alternatives' own arms, the rest are grippo's.

| Row | Before | After | Delta | Note |
| --- | ---: | ---: | ---: | --- |
| instr_cel_parse/refuse-span | 15,949,570 | 96,056,288 | +502.2% |  |
| instr_json_frame/lf-ndjson-scanner-chunk | 82,576 | 162,195 | +96.4% |  |
| instr_json_frame/lf-ndjson-chunk | 99,832 | 149,954 | +50.2% |  |
| vs_crates/syslog_anchored.grippo.early_miss | 148.3 | 206.7 | +39.4% |  |
| instr_grok_list/cold-5424-regex | 2,124,945 | 2,709,456 | +27.5% |  |
| instr_grok_list/cold-5424-regex-first | 2,125,159 | 2,708,726 | +27.5% |  |
| instr_set/first/absent | 753.0 | 897.1 | +19.1% |  |
| instr_set/set/absent | 752.0 | 881.1 | +17.2% |  |
| instr_scrub/text-url | 40,567 | 45,421 | +12.0% |  |
| vs_crates/kv.grippo.late_miss | 381.6 | 415.8 | +9.0% |  |
| instr_scrub/cold-scrub-clean-first | 485,966,616 | 527,456,462 | +8.5% |  |
| instr_scrub/json1k-clean | 100,282 | 108,656 | +8.4% |  |
| instr_scrub/cold-scrub-first | 487,421,810 | 527,445,264 | +8.2% |  |
| instr_scrub/cold-scrub | 483,151,825 | 522,281,345 | +8.1% |  |
| instr_strmatch/x-byte-count | 275.0 | 297.0 | +8.0% |  |
| instr_xml_fields/docs-parse | 420,998 | 453,941 | +7.8% |  |
| instr_scrub/cold-scrub-clean | 484,605,347 | 520,922,748 | +7.5% |  |
| instr_paths_small/json-small-get1f-walk | 698.1 | 745.8 | +6.8% |  |
| instr_scrub/cold-scrub-hand-first | 224,666,754 | 239,634,089 | +6.7% |  |
| instr_scrub/cold-scrub-hand | 224,786,489 | 239,712,357 | +6.6% |  |
| instr_detect/xml-auto | 435,720 | 464,323 | +6.6% |  |
| instr_detect/xml-named | 434,984 | 463,281 | +6.5% |  |
| instr_strmatch/s0-secret-sshd-window | 257.0 | 273.0 | +6.2% |  |
| vs_crates/access_anchored.grippo.late_miss | 194.2 | 206.2 | +6.2% |  |
| instr_scrub/net-user-regex047-cold | 81,988 | 86,502 | +5.5% |  |
| instr_scrub/net-user-none-cold | 63,312 | 66,499 | +5.0% |  |
| instr_strmatch/s0-password-sshd-window | 418.0 | 439.0 | +5.0% |  |
| instr_scrub/net-user-regexmain-cold | 83,341 | 87,510 | +5.0% |  |
| vs_crates/access.grippo.early_miss | 284.6 | 298.6 | +4.9% |  |
| W7/compile-routing | 17,599,399 | 18,370,742 | +4.4% |  |
| instr_grok_list/each | 2,096 | 2,187 | +4.3% |  |
| vs_crates/firewall.grippo.hit | 9,399 | 9,799 | +4.3% |  |
| instr_time/invalid_syslog/hand | 26,669 | 27,671 | +3.8% |  |
| W1/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W2/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W3/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W4/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W5/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W6/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W7/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| instr_scrub/json200-clean | 24,630 | 25,486 | +3.5% |  |
| instr_scrub/fields-clone | 663.0 | 686.0 | +3.5% |  |
| instr_scrub/text-url-password | 41,081 | 42,467 | +3.4% |  |
| instr_xml_fields/events-parse | 72,683 | 75,121 | +3.4% |  |
| instr_scrub/net-user-regex047-warm | 45,415 | 46,887 | +3.2% |  |
| instr_xml_repeats/events-parse | 71,311 | 73,595 | +3.2% |  |
| instr_strmatch/s0-password-long-window | 502.0 | 518.0 | +3.2% |  |
| instr_strmatch/s0-secret-long-window | 502.0 | 518.0 | +3.2% |  |
| vs_crates/access.grippo.late_miss | 884.7 | 912.1 | +3.1% |  |
| instr_scrub/net-user-regexmain-warm | 46,529 | 47,954 | +3.1% |  |
| instr_ua/grippo/device | 47,984 | 49,358 | +2.9% |  |
| vs_crates/kv.grok_crate.late_miss | 6,914 | 7,105 | +2.8% | the alternative's own arm |
| instr_set/first/ecs_fault | 30,532 | 31,317 | +2.6% |  |
| instr_scrub/text-many-tokens | 646,445 | 663,012 | +2.6% |  |
| instr_set/set/ecs_fault | 30,525 | 31,300 | +2.5% |  |
| instr_strmatch/s0-password-short-window | 238.0 | 244.0 | +2.5% |  |
| instr_strmatch/s0-secret-short-window | 238.0 | 244.0 | +2.5% |  |
| vs_crates/access_anchored.regex_reuse.hit | 22,149 | 22,703 | +2.5% | the alternative's own arm |
| vs_crates/access_anchored.regex.hit | 22,335 | 22,888 | +2.5% | the alternative's own arm |
| instr_syslog/nopri-lines | 2,329 | 2,385 | +2.4% |  |
| vs_crates/access.grippo.hit | 9,496 | 9,720 | +2.4% |  |
| vs_crates/access.regex_reuse.hit | 27,600 | 28,248 | +2.3% | the alternative's own arm |
| vs_crates/access.regex.hit | 27,772 | 28,420 | +2.3% | the alternative's own arm |
| instr_set/hand/swapped_miss | 2,222 | 2,271 | +2.2% |  |
| vs_crates/kv.grok_crate.hit | 10,902 | 11,140 | +2.2% | the alternative's own arm |
| instr_syslog/shaped-no-evidence | 3,356 | 3,426 | +2.1% |  |
| instr_strmatch/x-once-start-for | 479.0 | 489.0 | +2.1% |  |
| instr_syslog/no-timestamp | 3,328 | 3,397 | +2.1% |  |
| instr_syslog/plain-through-nopri | 3,548 | 3,621 | +2.1% |  |
| instr_syslog/plain3164 | 3,631 | 3,705 | +2.0% |  |
| instr_grok_list/regex-5424-sd | 17,388 | 17,742 | +2.0% |  |

- The `instr_scrub` rows move with their hand-written arms (cold-scrub-hand +6.6%, cold-scrub +8.1%), and the committed corpus differs between the two trees. Those rows move with the data as well as the code.
- `instr_cel_parse/refuse-span` reads each refusal's span, which runs cel's parser for the diagnostic. It went from 15.9M to 96.1M instructions. The compile arms on that example fell: `grippo` 583.2M to 105.2M.
- The two `instr_json_frame` `lf-ndjson` chunk rows and `vs_crates/syslog_anchored.grippo.early_miss` (148 to 207 instructions, the regex crate takes 335) are the largest moves in grippo's own rows after the span row.

## Losses to the alternative

52 rows are behind the alternative they're set against. The 9 `instr_strmatch` and `instr_ua` rows below show their gap on 0.4.0 too, and 8 of them lost then as well. `is-match` is the new one (0.4.0 was 0.16% ahead). Under 1% is inside the noise of the two arms.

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

- 43 `instr_time` rows are behind jiff 1.1.1, which has no 0.4.0 figure to compare (the arm carried jiff 1.0.3). 33 are epoch rows, 1.1% to 15.4% behind. 10 are the `held_int` rows, 17.5% to 34.6% behind. 0.4.0 took 743 instructions to parse an integer epoch with `parse_value`, 0.5.0 takes 75 and jiff 69.
- `instr_cel_parse/grippo` and `instr_grok_list/grippo` are listed against arms that aren't alternatives (`refuse-span`, and the `other` case of a grok list), so they're left out of the 52.
- logfmt has no 0.5.0 rows. `instr_logfmt` fails its own setup check at this revision, because the pairs, query and prometheus counts it holds moved.

## Method

### Where the numbers come from

Every figure is x86_64. There's no arm64 bench host, so there's no arm64 column. The NEON paths run their tests under emulation and nothing more.

Instruction counts come from a 32-core build host or the bench host, and a table names which. Anything timed runs on the bench host alone: a quiet hybrid i7-1255U, pinned to one fast core after a 45 s warm-up.

The build is the release profile with fat LTO, one codegen unit and `-C target-cpu=x86-64-v3` with PCLMULQDQ. We call that the tuned build ([build-optimisation.md](build-optimisation.md)). A row with PGO or BOLT on top says so. grippo is a library, so your binary's build decides how fast it runs, not ours.

The allocator is glibc malloc with `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`. Without that setting an allocation-heavy count moves about 3% from one process to the next ([why](benchmarks.md#why-a-count-moves-between-runs)).

We follow the suite's bench standard, and it has three kinds. A number is never set against one of another kind, tool or build.

| Kind | What it counts | Run with | Used for |
| --- | --- | --- | --- |
| W benches | `instructions:u` an operation of a whole application step on corpus data, and CPU time on the bench host | Gungraun (`cargo bench -p grippo-bench --bench instr`) | The gates. A change that moves cost between stages shows here |
| Micro benches | `instructions:u` a call, the slope between two run lengths so start-up drops out | `scripts/bench_optimised.py` over `crates/grippo/examples/instr_*.rs` | One primitive against the code you'd otherwise write or the crate you'd otherwise use |
| Criterion | ns a call | `cargo bench --bench <name>` | The older sections of [benchmarks.md](benchmarks.md), and the cost table `grippo::cost` reads |

Why instructions and not time? Identical source compiled twice has moved up to 13% in time and 11.5% in instructions a call on a small function. Between runs of one binary, though, a count repeats to 0.01%. So instructions gate a change and CPU time checks the count didn't miss something (SIMD width, cache misses, a syscall).

The W harness is ported from Derek's Gungraun bench automation framework.

### How to run them

```sh
hyperi-ci bench install-runner                                # the gungraun-runner Cargo.lock resolves to
cargo bench -p grippo-bench --bench instr -- --default-tool=perf   # W1 to W7
python3 scripts/bench_optimised.py instr_strmatch --instructions --side --pin 0 --features strmatch
python3 scripts/bench_optimised.py instr_strmatch --instructions --base SHA --features strmatch   # your tree against a revision
cargo bench --bench vs_crates --features grok --no-run         # then scripts/bench_vs_crates.py
```

`--base REV` builds REV and your tree in one worktree, because the same code built in another directory doesn't count the same. On a hybrid CPU, `--pin` it.

## How grippo gets there

Purpose-built code usually beats general-purpose code. So grippo breaks a regex or grok pattern into typed primitives, one per sub-pattern. The timestamp and IP scanners took 11 to 192 ns on the bench lines whatever the line's length, because they stop at the field's end. The regex crate's lazy DFA costs about 1.4 ns for every byte it reads.

From there it's a handful of ideas, used everywhere they fit:

- Try the cheap thing first. A grok parser runs its steps from the start of the line before the DFA. That took a timestamp-level-message hit from 397 to 178 ns, under PCRE2-JIT's 306.
- Compile what you can. `grok!` and the stock formats write each pattern as straight-line Rust at build time. An anchored syslog hit runs 2,338 instructions against 19,471 for the regex crate reusing its capture locations.
- Read once. JSON and XML are walked once and each field written as it's reached, with no value tree and no second parse. On 300 real lines a pass went from 1,069 to 268.5 us (Criterion, PGO and BOLT).
- Read wide. Strings, brackets, class runs and digits are read 8, 16, 32 or 64 bytes a step. A 1 KB `NOTSPACE` run went from 664 to 33 ns.
- Allocate nothing per record. A miss makes no malloc, and a rewritten value goes straight into the sink's buffer.
- Pay for a plan only once it pays back. A literal set plans its Teddy order after 32 KiB of search. A single search that spans 32 KiB plans after a 4 KiB probe, so a match near the start never pays for it.

[Techniques](benchmarks.md#techniques) has all of them, each with the code it replaced and its measured gain.
| Technique | What it does | Where it won (under `crates/grippo/src/sub/`) | Measured gain | The code it needs |
| --- | --- | --- | --- | --- |
| One anchored automaton search for a start-anchored literal set | Searches the whole set in one pass from the start of the line. | PR 83, `strmatch/strmatch/classify.rs` and `plan.rs` | `^(\d)\.(\d)`: 87,855 to 7,900 instructions a pass | N literals tried in turn at one position |
| Teddy for small literal sets | Searches a set of up to 64 literals with Teddy's SIMD buckets, chosen in one place. | PR 115, `strmatch/strmatch/scan.rs` | `find-ascii-ci-set` 981 to 354 and `find-set-2byte` 1,251 to 239 instructions | A literal set of up to 64 patterns searched with Aho-Corasick alone |
| Pick Teddy's buckets by first-byte frequency | Orders a literal set so aho-corasick's Teddy shares a bucket among patterns whose first bytes are alike, scored as Hyperscan's Teddy compiler scores buckets. | `strmatch/strmatch/scan.rs` (`teddy_order`) | 32-word miss 26,831-44,421 to 10,969 instructions in every order, 64-word miss 74,955-93,112 to 19,262 | A literal set handed to Teddy in the caller's order |
| A byte-by-byte test for an anchored ASCII class | Tests one class or literal byte at a time and skips the regex engine. | PR 92, `strmatch/strmatch/classify.rs` | `^[0-7]`: 235 to 82. `^\d\d`: 253 to 89. `^[A-Z]{2}-`: 254 to 77 (instructions a find) | `^` followed by up to 16 ASCII class or literal bytes |
| Take the cache when the iterator is made | Leases the Regex tier's search cache at `find_iter` and holds it to the last match. | PR 98, `strmatch/strmatch/plan.rs` | All 276 Regex rows drop 2 to 52 instructions an iteration. Rows losing to fancy-regex by over 2% fall from 115 to 23 | A per-call lease taken inside a loop the caller drives |
| Read a JSON string 64 bytes a step | Finds the closing quote with block masks in place of stopping at every quote or escape. | PR 90, `json/json/closer.rs` | json-file framing: 14,413.9 to 3,547.5 instructions a record (-75.4%) | A scan that stops at every quote or escape |
| Pass field names down the walk as `&str` | Borrows each name for the walk in place of owning or cloning a key per value. | PR 105, `formats/format/tree.rs` | TOML -7.4%, MessagePack -19.4%, protobuf -15.1% in instructions. With glibc's malloc cache off: -15.8%, -31.7%, -23.8% | A walker that owns or clones a key per value |
| Quote header names once | Builds the quoted field names when the header is read and reuses them for every record. | PR 108, `parser/parse/columns.rs` | W3C -27.4% and CSV -52.2% in instructions a record | Names fixed for a stream and quoted per record |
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
| Copy 16 bytes of a string and test the same 16 | Copies a block of the string to the output and tests that block for a quote, a backslash or a control byte, so a string with nothing to escape is one pass. A string of 8 to 15 bytes takes two overlapping loads and a shorter one a byte table. The first escape moves the rest to a cold path that reserves the worst case once. The same loads say whether a byte past ASCII was there, so only that string gets a UTF-8 check. SSE2 on x86_64 and a portable loop elsewhere. | `kernel/kernel/json.rs`, used by `core/escape.rs`, `record/record/fields.rs`, `record/record/json.rs` and `xml/xml/tape.rs` | `instr_json_write`, instructions a record, write only: xml-events 61,674 to 48,447, xml-docs 303,788 to 254,900, json-small 8,890 to 7,930, json-mid 22,262 to 18,317, json-wide 205,086 to 172,337, logfmt 4,841 to 3,924. Every field of a Sysmon record as a string: 9,713, against 16,021 for json-escape-simd 3.1.3, which is faster past 64 bytes and where a string holds an escape | A scan for the next escape, then a copy of the run before it |
| Write the JSON over the names as they arrive | Keeps the objects the previous name left open, closes those the next name isn't under and opens the rest. A second value under a key puts a `[` where the first began, and a value with names below it takes `{"#text":` there, each one `insert` into the output. A record the pass can't place is written by the tree, with the same bytes. | `record/record/fields/stream.rs`, with `fields/tree.rs` as the fallback | `instr_json_write`, instructions a record, write only, after the string kernel: xml-events 48,447 to 32,886, xml-docs 254,900 to 217,524, json-small 7,930 to 5,601, json-mid 18,317 to 12,913, json-wide 172,337 to 155,067, logfmt 3,924 to 2,964. Parse and write together fall 5.1% to 14.9%. `serde_json::to_string` of the same JSON is 29,062, 99,576, 5,972, 10,635, 98,043 and 2,771 | A tree built to group names a parser already wrote together |
| Lowercase a short name on the stack | Folds a name of up to 64 bytes into a stack buffer and compares it there, in place of a new lowercased string. | `formats/format/http.rs`, with `kernel/lower.rs` shared by `text/domain.rs`, `text/html.rs`, `xml/xml/mod.rs` and scrub | HTTP 16,291 to 12,843 instructions a pass (-21.2%), now under httparse's 14,797 | A `String` from `to_ascii_lowercase` for every header name and content type |
| A scan for one-byte delimiters | Reads one-byte `key=value` delimiters with a scan that skips the multi-byte check. | `formats/format/kv.rs`, in the key=value delimiters section below | Against the per-byte `starts_with` check: 1 KB miss 1,236 to 666 ns, 1 KB hit 965 to 594 ns (27 Nov 2026) | A multi-byte reader given one-byte delimiters |
| Read a fixed-width head as two 64-bit words | Checks every digit and literal of `YYYY-MM-DDTHH:MM` at once with one XOR, one add and one OR, and one multiply leaves each digit pair's value. | `field/time/iso.rs` and `kernel.rs` | iso_z 550.5 to 430.8, iso_offset 578.7 to 464.2, invalid_iso 284.0 to 214.0 instructions | A digit-at-a-time read of a fixed-width numeric layout |
| Read the usual tail at fixed positions | Reads two-digit seconds, the fraction as one word and a `Z` or `+hh:mm` zone at fixed places, and hands any other tail to the general reader. | `field/time/kernel.rs` | iso_z 681.6 to 576.1 for the fixed places, then 430.8 to 381.9 for the word reads (instructions) | A general reader walking a tail that nearly always has one layout |
| Compile a format once into steps | Builds a format's steps with the format, so a parse walks the steps and never re-reads the format. | `field/time/strptime.rs` and `layout.rs` | strptime clf 1,605.9 to 1,324.5 instructions. Java syslog rows -8% to -11% | A format string read again on every call |
| Sum a short integer's digits in line | Checks and sums up to 18 ASCII digits eight at a time in `int()`, where the standard library's `i64` parse is an out-of-line call. | `expr/expr/program.rs` | Twelve `int()` filters over one column, Callgrind net of setup: JSON 6,779 to 6,251 instructions an iteration (-7.8%), field list 8,901 to 8,373 (-5.9%), XML 11,238 to 11,179 (-0.5%, its EventID has 4 digits) | A `str::parse::<i64>` on text of 18 digits or fewer in a hot filter |
| Read a fixed clock, year, offset and fraction as words | Reads `HH:MM:SS`, a four-digit year and a trailing `+hhmm` offset as one word each in the CLF, syslog and RFC 2822 kernels, the way the ISO head is read. | `field/time/kernel.rs` | syslog_noyear 395.1 to 359.1, clf 421.4 to 360.4, http_date 456.0 to 407.9, splunk_n 461.3 to 442.1, invalid_clf 468.3 to 409.3 instructions | A digit-at-a-time read of a clock, year or offset that has one layout |
| Map a layout table onto the word-read kernels | Looks a compiled strptime or Java layout up in one table of kernels, so a pattern that spells the CLF, syslog, RFC 2822 or `yyyy-MM-dd HH:mm:ss z` layout reads through the word-read kernels. | `field/time/kernel.rs` and `java.rs` | clf strptime 1,329.5 to 379.4, invalid_clf strptime 1,856.6 to 429.3, syslog_noyear Java 1,518.3 to 360.5, invalid_syslog Java 2,318.5 to 426.5, java_z 1,986.0 to 551.9, rfc2822_named 1,042.2 to 354.1 instructions | A format string that spells a layout a kernel reads, sent to the general reader |
| Make each kernel an `inline(never)` function | Keeps `Kernel::read` a jump to its kernel. Inlined, LLVM hoists the constants the kernels share into `read` and adds two `add` fixups to every call. | `field/time/kernel.rs` | ymd_hms_utc 324.4 to 327.4 (+0.9%) with the kernels inlined, 321.4 outlined, 3.0 under the start (instructions) | A dispatch over several kernels compiled into one function |
| Return a read's result in one slot | A reader writes its `Result<Stamp, TimeError>` into the caller's return slot and leaves by a jump. `parse` holds no frame, a kernel miss or a refused field is a tail call to a cold function with the same result type, and `parse_value` calls a reader of its own for each kind of number it doesn't read inline. `objdump -d` of `parse` shows no `push` and no `call`, and every arm ends in a `jmp`. | `field/time/mod.rs`, `kernel.rs` and `iso.rs` | Instructions a call: splunk_n 425.3 to 378.6, ymd_hms_utc 287.4 to 265.4, clf 308.8 to 281.6, syslog_noyear 279.5 to 250.7, iso_z 375.8 to 346.1, invalid_ymd_hms 361.3 to 305.3, invalid_clf 383.0 to 331.7, epoch_float 225.5 to 171.0, epoch_int 143.0 to 131.0. 34 of the 36 grippo arms take fewer and none more (12 Dec 2026) | A kernel's answer copied through two or three value types on its way out, and a frame that saves the registers of the largest reader |
| Say why a read refuses where its test fails | A reader returns `Result<Placed, Refusal>` from the test that failed, and the caller leaves by a tail call to the range error for that reason, so no second function works the cause out again. A text that is neither a date and time nor a date alone is a jump to a function of its own. A count in seconds, milliseconds or microseconds is built in the caller by jiff's constructor for the unit, with the range tested first so the constructor's own test folds away and the seconds test ahead of the other two. A float of seconds is rounded to a count by one `cvtsd2si` and tested by dividing back. | `field/time/kernel.rs`, `iso.rs` and `mod.rs` | Instructions a call: invalid_ymd_hms 305 to 232, invalid_syslog 294 to 226, invalid_clf 332 to 255, invalid_http_date 348 to 273, invalid_form_iso 133 to 111, epoch_int 131 to 78, epoch_int_ms 140 to 91, epoch_int_us 138 to 93, epoch_float 171 to 111. No grippo arm takes more, to the 2 instructions the zone rows move between two builds (12 Dec 2026) | A refusal that returns a bare no and works the cause out in a second function, and a two-part constructor on a path whose caller is large |
| Place a name's scope a level at a time and stop where it settles | Places each key against the scope paths and exceptions from the level above, keeps the levels the last name shared, and stops reading the path at the first level no rule can change below. XML builds an element's key list only when a name is read. | `scrub/scrub/scope.rs`, `scrub/scrub/mod.rs` and `record/record/xml.rs` | Scoped XML scrub, Callgrind net of setup: 452,980 to 390,045 instructions an event (-13.9%), 1.3% over the walk before scoped paths. The XML walk alone -1.4%, the unscoped scrub 0.0% and all four W4 steps +0.1% | A whole path rebuilt and matched against every rule for each name |
| Plan a record's edits with no list unless one is needed | Reads the names an edit pass leaves from the fields themselves unless a list or object is replaced whole, builds the fields-gone list only then, keeps a walk's event and survivor lists in the scratch and marks up to 64 fields seen on the stack. | `record/record/fields.rs`, `scrub/scrub/record.rs`, `walk.rs` and `mod.rs` | Callgrind net of setup, instructions a record: `fields-clean` 37,270 to 35,909 (-3.7%), `fields-secret` 53,957 to 51,712 (-4.2%), W3 `scrub` 78,772 to 77,501 (-1.6%), no other `instr_scrub` row over +0.3%. Allocations a record: `fields-clean` 8.0 to 3.0, `fields-secret` 25.0 to 16.0, `json200-clean` 1.0 to 0.0, W3 `scrub` 9.4 to 4.1 | A `Vec` or `vec![false; n]` built for each record, for a plan that is empty on a clean record |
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
| Scan back over a field's class bytes for a chain of class runs | Finds the last field of a line (`\w+=\S+$`, `[^ ]+$`) by scanning back over the bytes of its class with a table, then reads the chain forward from where that run starts. A byte past ASCII that the class holds goes to the regex engine. | `strmatch/strmatch/endrun.rs` | `\w+=\S+$` under Java's `$`: 633.6 to 433.0 instructions a line (-31.7%), 31.9% under the regex arm. `[^ ]+$` under Java's and PCRE's `$`: 1,099.0 to 371.0 (-66.2%), 65.4% under the regex arm on the stripped line | A reverse regex search for a field whose bytes all share one class |
| Read a found string once | Takes a string's end, its control bytes and its escapes from one scan, and turns text that is all ASCII into a `&str` with no UTF-8 check. `from_utf8` runs only where a byte has its high bit set. | `json/json/paths.rs`, `kernel/kernel/quoted.rs` (`text`) and `record/record/json/keyed.rs` | `Paths` small `get4` 4,608 to 3,196 instructions (-30.6%), `get1f` 2,222 to 1,144 (-48.5%), `first4` -29.8%, `last4` -29.5%. Record-side JSON filters in the W1 to W7 suite -1.7% to -16.4%, no arm up more than 0.30% | A found string scanned for its end, again for its escapes and again for its UTF-8 |
| Match a member's key on its quoted bytes | Compares a key with the record's quoted bytes, closing quote first, a word at a time, where a node holds up to 8 plain keys. A byte table ends numbers and literals, and the string scan says whether every escape is plain. The string scan is inlined into the walk and the ASCII test steps 32 bytes. | `json/json/paths.rs`, `kernel/kernel/quoted.rs` (`string_end`, `text`) and `core/path.rs` (`same_bytes`, `escapes_ok`) | `Paths` small `get4` 3,196 to 2,261 instructions (-29.3%), `get1f` 1,144 to 893 (-21.9%), wide `get4` 7,884 to 6,776 (-14.1%). Every row of `instr_paths_small` at or under its best checked sonic-rs row. Record-side JSON filters in the W1 to W7 suite -2.1% to -17.8% against the build before both changes, worst rise +0.19% | A key found by binary search on every member, and a found string's escapes decoded to be checked |
| Walk a masked array with no buffer | Skips a child that no wanted slot leads to as the array walk advances, and finds the last wanted child once, where the walk collected the wanted children into a `Vec` for every array. | `json/json/paths.rs` (`Walk::array`) | `mask` over 8 wide records 9,762 to 9,736 instructions (-0.27%), and the `Vec` per array is gone | A `Vec` built to filter a list that is read once |

### What won and what lost

Each grind round carries these to the rest of the codebase. [benchmarks.md](benchmarks.md#techniques) has the full table with every figure and the code it replaced.

| Technique | Best measured result |
| --- | --- |
| Read a JSON string 64 bytes a step | json-file framing 14,414 to 3,548 instructions a record (-75%) |
| Order a literal set's Teddy buckets by first-byte frequency | 64-word miss 74,955-93,112 to 19,262 instructions, in every order |
| A held repeat for repeated groups | `^%{SYSLOG5424LINE}$` with structured data 21,788 to 4,410 instructions (-80%) |
| A Pratt parser for the CEL subset it can prove equal | CEL parse -79% in instructions |
| A 256-entry table, then vector steps, for a class run | 1 KB `NOTSPACE` 664 to 33 ns (Criterion) |
| Map a time layout onto word-read kernels | clf strptime 1,330 to 379 instructions |
| Return a read's result in one slot, tail-call the cold paths | `epoch_int` 131 to 78 instructions, and 34 of 36 time arms down |
| Jump to the next delimiter with `memchr2` | LEEF 6,425 to 2,764 instructions a line (-57%) |
| Quote header names once a stream | CSV -52% instructions a record, 5.1 times under the csv crate |
| One tree of a record's names, built in one pass | wide record 401,929 to 152,395 instructions |
| Lowercase a short name on the stack | HTTP 16,291 to 12,843 instructions, now under httparse |
| Format an integer with `format_into` | epoch ms render 891 to 282 instructions |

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
| Seconds tested first in a reader's count gate, the other units behind cold hints | epoch counts | `epoch_int` reader 73 to 71 instructions, but milliseconds +4.8%, microseconds +6.1%, nanoseconds +7.7% and `Auto` +6.5%. Without the hints the compiler builds the same jump table |

## Grok

### Compiled stock formats against PCRE2-JIT

Compiled hits beat DFA plus PCRE2-JIT on all three stock formats (access log 326 against 621 ns, syslog 166 against 554, firewall deny 491 against 652), and syslog sits within 12% of PCRE2-JIT with no DFA in front (28 Nov 2026, bench host). Three fixes got it there. Compiled code follows the steps' first-try score, so misses that fail late stop paying for it and then the DFA (725 ns on the access log). A lazy field up to a literal tries each occurrence in turn. A failed try records how far it read, so a miss checks that prefix for UTF-8 once, where each try had re-checked it (63% of a 1,591 ns firewall hit). [Rows](benchmarks.md#compiled-stock-formats-against-pcre2-jit).

### Quoted strings

The quoted-string field asks `memchr2` for the next quote or backslash, 32 bytes a step. A field hit went from 12.6 to 5.4 ns, and an access-log line through grok from 738 to 373 ns at 1 KB (28 Nov 2026, bench host, tuned build). A miss costs 0.5 ns more. [Rows](benchmarks.md#quoted-strings).

### A run of a character class

Class runs ask how many bytes at the start of a slice are in a set. A 256-entry table beat the shift test 5 times on a line of tokens. Vector steps cost about 3 ns at any length, so they lose to the table on a run of 1 to 3 bytes and win from 8 up (7 times at 256), and a slice of 16 bytes or more goes to them. 1 KB of `NOTSPACE` went from 664 to 33 ns (28 Nov 2026, bench host, PGO and BOLT). [Rows](benchmarks.md#a-run-of-a-character-class).

### Java's `$` and the field validators

`java_line_end` was the whole Java cost: the backtracking tier read every `$` through a lookahead for a final line terminator. It runs a second build of the pattern, without the rewrite, on a line with no terminator, which took the gsub from 2,900 to 2,280 ns. The `IPV4` validator went from 54.9 to 29.9 ns by reading each octet as bytes, not a parsed `&str` (2 Dec 2026, busy build host, rows move up to 8%). [Rows](benchmarks.md#javas--and-the-field-validators).

### Profile-guided builds

A build trained on half of each reference line set and timed on the other half took 8 to 28% off a grok line, most on the step interpreter and least on compiled code, which has its branches in source order (28 Nov 2026, bench host). BOLT on top wasn't measured. [build-optimisation.md](build-optimisation.md#profile-guided-builds-and-bolt) has how it works and [the rows](benchmarks.md#profile-guided-builds) the steps for your binary.

## Literal sets

### A literal set in any order

aho-corasick's Teddy puts each pattern in a bucket by the order it was added, so the order a caller wrote `a|b|c` in decided how many false candidates a scan raised. grippo picks the order once a set has searched enough bytes to pay for the plan: a greedy order after 32 KiB and two passes of moves and swaps after 1 MiB. A 64-word miss went from 74,955-93,112 to 19,262 instructions in every order, against the regex crate's 74,797-127,430 (12 Dec 2026, build host). The build costs 2.6 to 4.6% more than with no planner. [Rows](benchmarks.md#a-literal-set-in-any-order).

### A dense literal set

Where matches sit a few bytes apart, a Teddy search pays its start-up and false candidates for a short skip. An iterator over a set whose Teddy holds more than 16 patterns walks aho-corasick's DFA while matches come dense, and hands back to Teddy where the DFA sits in its start state. 32 words, hit went from 164,974 to 79,851 instructions an iteration, under aho-corasick's default 119,511 (12 Dec 2026, bench host). [Rows](benchmarks.md#a-dense-literal-set).

### Building on demand

An engine built up front costs every short job its build. Three engines wait instead, each starting on one that builds cheaply. Each counts the instructions its searches would have saved, and builds once they cover its build. Once the count reaches an eighth of the build, the haystack a search has left counts too, so one long search builds early.

| Engine | Starts on | Build priced at | Saves |
| --- | --- | --- | --- |
| The walk of a dense literal set | Teddy | 4,400 instructions a literal byte, plus 40K | 10 a dense byte at 17 patterns, 33 at 32, 51 at 64 |
| More than 64 literals | aho-corasick's noncontiguous NFA | 4 a byte of the NFA's heap | 2 a byte searched |
| A regex meta would give a dense DFA | meta's lazy DFA | 55,000 an NFA state, plus 100K | 9 a byte searched |

The prices are fitted to the sshd words and the PCRE kv regex. A dense build that holds no more heap than the lazy regex is never bought. A cold 32-word job at 64 KiB takes 2.22M instructions against aho-corasick's 2.68M, where built up front it took 3.41M (13 Dec 2026, bench host). [Rows](benchmarks.md#building-on-demand).

## JSON

### JSON: why sonic-rs lost, and why it shouldn't have

Dropped into the NDJSON parser in place of serde_json, sonic-rs came out slower on three of four inputs on every build we tried, 1.07 to 1.60 times serde_json's time. On its published case in our harness it won every case (0.17 to 0.86 of serde_json's time). So the loss was the parser around it: a byte-at-a-time depth check (16.5% of a profile), nested objects validated and then parsed again (18%), and twice serde_json's share in malloc and free. The rule: when a well-known library loses, run its published case in our harness on our build before blaming it (28 Nov 2026, bench host). [Rows](benchmarks.md#json-why-sonic-rs-lost-and-why-it-shouldnt-have).

### JSON, read once

The NDJSON parser walks a record once: a serde visitor writes each field as sonic-rs reaches it, with no value tree and no second parse of nested text. On 300 real lines a pass went from 1,069 to 268.5 us, 4 times faster at 895 ns a line (28 Nov 2026, bench host, Criterion, PGO and BOLT). A flat 64-byte line costs 11 ns more on that build, where sonic-rs's fixed cost per record shows. [Rows](benchmarks.md#json-read-once).

### A record cut short

A record whose last byte other than white space isn't `}` gets one scan of its brackets outside strings, so a root that never closes is `Incomplete` with no walk. 256 B lines cut short went from 13,415 to 458 instructions a line (-96.6%), and a line that parses pays 13 to 16 more (7 Dec 2026, build host). [Rows](benchmarks.md#a-record-cut-short).

### JSON fields from small records

`json::Paths` reads a few named fields from a record. Every row is at or under the best checked sonic-rs row: small `get1f` is 893 instructions against `get`'s 920, small `get4` 2,261 against 3,214 for the `Value` row, and the wide rows are 2 to 6 times under (12 Dec 2026, build host). Two changes got there. A found string is scanned once, and ASCII text becomes a `&str` with no UTF-8 check. A node of up to 8 plain keys is matched on the record's quoted bytes. Nested reads are 5% under the best checked sonic-rs row on `nest`, 49% on `idx` and 69% on `mask` (13 Dec 2026). [Rows](benchmarks.md#json-fields-from-small-records), and [below the top level](benchmarks.md#json-fields-below-the-top-level).

## XML and CEL

### XML, read once

The `xml` parser walks a document's events once and writes each field as it reaches it. A 1 KB document costs about 2.3 us, 5.5 times less than `xml::to_json` and then the JSON parser, and the parser reads about 445 MB a second (28 Nov 2026, bench host, PGO and BOLT). Of seven XML crates and a memchr scanner of ours, the scanner is 2.2 to 2.6 times as fast as quick-xml at every size (30 Nov 2026), which is why `xml::Paths` is built on a scanner of our own. [Rows](benchmarks.md#xml-read-once), and [the readers compared](benchmarks.md#xml-readers-compared).

### Three paths from an XML document

`xml::Paths` reads three fields and stops. An early read costs the same at every size, because the walk stops once it has its three. A read that has to reach the end takes 28% less time than quick-xml's bare events (605 against 835 us at 4 KB), because the subtrees no path wants are skipped by depth (30 Nov 2026, bench host). [Rows](benchmarks.md#three-paths-from-an-xml-document).

### CEL filters

A filter runs whole, field reads included, three ways: grippo's lowered checks, cel's interpreter and a hand-written sonic-rs `==`. Lowered filters run 48 to 158 times as fast as the interpreter on small records and 15 to 18 times on a large one, and a lowered `==` costs 1.1 to 1.2 times the hand-written one (6 Dec 2026, bench host, PGO and BOLT). 986 filters as one `ProgramSet` answer in 623 to 647 ns a record, where run one by one they take 67 to 73 us when the match comes last or never. [Rows](benchmarks.md#cel-filters).

### First match and one `==`, in instructions

The set beats the hand-written loop of two sonic-rs reads and two `HashMap` lookups: `matching` takes 0.90 to 0.94 times its instructions and `first` 0.80 to 0.87 times (986 rows over three 55 to 64 byte records, 11 Dec 2026, build host). On 6 Dec `matching` lost by 1.7 to 1.9 times. One lowered `==` costs 1.34 times the hand-written read, 1,134 instructions against 849 on a 64-byte record. [Rows](benchmarks.md#first-match-and-one--in-instructions).

## The driver and framing

### The driver

`ParsePlan` runs a chain: it picks each hop's parser, hands bodies and values on, and keeps fields in order. A named hop adds about 30 ns to its parser and a second about 25 more. `auto` adds one signature pass, 25 to 30 ns on a syslog line, and `auto*` looks at every value a parser writes, about 13 ns each. So name the parsers on a hot path and keep `auto*` for nesting you don't know (28 Nov 2026, bench host, PGO and BOLT). Against the layered driver it replaced, four formats in turn went from 956 to 673 ns. [Rows](benchmarks.md#the-driver).

### Detecting a format

The detector tests the start of a line against the anchored markers first, and searches for the others only for the formats still possible and only as far as they can sit. A 1 KB line nothing claims went from 1,611 to 95.7 ns, and with 16 grok formats registered from 2,532 to 95.7 ns once a pattern that can only match from the start anchors its marker there. The prefilter stays on: off, the mixed stream gave back its gain (1,081 against 926 ns). [Rows](benchmarks.md#detecting-a-format).

### Framing JSON

The JSON splits find where a value closes by its brackets and quotes, 64 bytes a step on the masks `depth_within` uses. `json_concat` went from 9,228.5 to 2,840.0 instructions a record (-69%, 6 Dec 2026), and json-file from 14,413.9 to 3,547.5 once the string scan read 64 bytes a step. That is 4.6 times under sonic-rs `get_many` and 7.3 times under its struct read (11 Dec 2026, build host). [Rows](benchmarks.md#framing-json).

### Stream splits against hand-written code

A stream plan that holds nothing between inputs runs a stateless kernel over the next one. LF and NUL find their delimiters 64 bytes a step and octet counting reads each count in place. MessagePack went from 992.0 to 818.0 instructions a record, and W3's `receiver.frame` fell 30.5%, from 76.4m to 53.1m instructions. The hand loops do less than grippo, so each ratio against them is an upper bound on what framing costs (12 and 13 Dec 2026). [Rows](benchmarks.md#stream-splits-against-hand-written-code).

## Formats

### key=value delimiters of several bytes

Checking each byte for a multi-byte delimiter made the key=value parser 1.3 to 1.7 times slower. A 256-entry table of the bytes a delimiter can start with means most bytes cost one lookup, and a scan of its own for one-byte delimiters, which nearly every source uses, put misses 28 to 31% under where they started and hits within 7% (27 Nov 2026). [Rows](benchmarks.md#keyvalue-delimiters-of-several-bytes).

### CSV and logfmt against what a developer would write

CSV runs 5.1 times under the csv crate (1,184,111 against 6,056,065 instructions for a pass of 557 records, 13 Dec 2026, bench host) because each header name is quoted once when the header is read. logfmt takes 2,300.8 instructions a line against 3,006.9 for a split that writes the same fields, 23% fewer (build host, df10da1be, 16 Dec 2026). [Rows](benchmarks.md#csv-and-logfmt-against-what-a-developer-would-write).

### Formats over the crates they wrap

The http, ini, toml, msgpack and protobuf parsers each wrap a crate, so a row counts what grippo adds on top. HTTP runs 15.5% under httparse since it lowercases each header name and the content type on the stack, MessagePack 4.4% under rmpv, and INI, TOML and protobuf within 1% of their crates. W3C has no crate: it runs 14.4 times under the csv crate and 4% under a hand split (13 Dec 2026, bench host). [Rows](benchmarks.md#formats-over-the-crates-they-wrap).

### Against ripgrep

ripgrep is the fastest line search we know of, so it sets the floor for rejecting lines. For a pattern anchored at the start grippo rejects a line from its first few bytes: 332,500 lines in 0.010 s (30 ns a line) against 0.28 s for `rg -c`. For an unanchored pattern grippo is level with rg (0.097 s against 0.09 to 0.11 s) while also writing every field (27 Nov 2026). [Rows](benchmarks.md#against-ripgrep).

## Scrubbing and timestamps

### Scrubbing a line

A 256-byte line with nothing to redact cost 5.9 us through `Scrubber::bundled()`. One search over all the PII patterns says which checks have a candidate, and a name is compared only with the credential terms that end in its last letter: 5.91 to 3.41 us (28 Nov 2026, bench host, PGO). Reading keys from separators and putting the rules' 244 keywords on a DFA took a line with no rule's keyword from 3.66 to 1.83 us (29 Nov 2026). On 16,834 real lines every layer went from 15.8 to 10.0 us a line: the email check reads back from each at sign, the PII search past ASCII drops its word boundaries, and the generic secret rules got an 8 MiB DFA cache (29 Nov 2026). [Rows](benchmarks.md#scrubbing-a-line), and [real lines](benchmarks.md#real-lines).

### The scrub hot path

A scrub change is measured against main with the two binaries taking turns: instructions at 20,000 iterations, then elapsed time after a 45 s warm-up, and the gate is 2% of main's instructions on every arm. `fields-clone`, a copy no scrub change touches, moved from -2.1% to +6.7% in elapsed time across builds of identical code, so we gate on instructions (2 Dec 2026). The syslog reader's Cisco forms are off by default. With `cisco: true`, Cisco-style headers without Cisco evidence take 7.1% more instructions and the Cisco forms take 48% more (7 Dec 2026, build host). [Rows](benchmarks.md#the-scrub-hot-path).

### Timestamps against the crates

grippo's quickest reader takes the fewest instructions on 23 of the 32 sets that have an alternative among jiff, chrono, time, speedate and httpdate. The widest leads are `invalid_clf` (213 against 1,379), `clf` (264 against 1,490), `invalid_syslog` (184 against 987) and `syslog_noyear` (234 against 1,060) (13 Dec 2026, build host). An alternative takes fewer on the other 9, all count rows, by 1 to 9 instructions. By elapsed time grippo is quicker on 8 of 18 sets, ties on 2 and trails on 8 (12 Dec 2026, bench host). [Rows](benchmarks.md#timestamps-against-the-crates).

## Whole workloads

The `instr` bench in `crates/grippo-bench` counts the instructions of a whole application step on corpus data, so a change that moves cost between stages shows. [Whole workloads, in instructions](benchmarks.md#whole-workloads-in-instructions) has the method and the spread each count was read against.

### The workloads

| Workload | What it is | Where the cost sits | Rows |
| --- | --- | --- | --- |
| W1, a loader | JSON records into fields, typed rows and a store | Typing and building the row costs more than parsing it | [W1](benchmarks.md#w1-a-loader) |
| W2, a transform | grok the access log, then gsub, convert, a date and two CEL conditions | The steps cost twice the grok | [W2](benchmarks.md#w2-a-transform) |
| W3, a receiver | syslog framed, parsed, checked against 1,008 literals, filtered and scrubbed | Scrubbing is 74% of a line | [W3](benchmarks.md#w3-a-receiver) |
| W4, an agent | Windows events as XML, twelve filters, a mask and a scrub | The walk of the record, not the rules | [W4](benchmarks.md#w4-an-agent) |
| W5, hostile records | the worst JSON records of the corpus | Reading one value from a wide record through `Fields` costs 4.3 times the raw read | [W5](benchmarks.md#w5-hostile-records), [checking a record whole](benchmarks.md#checking-a-record-whole) |
| W6, binary records | MessagePack and OTLP protobuf into typed rows and fields | The typed row | [W6](benchmarks.md#w6-binary-records) |
| W7, the foundation arms | filter sets, first match, sizes, gzip, a compile of 632 rules | One `ProgramSet` against its rules run in turn | [filters](benchmarks.md#w7-the-arms-the-placements-add-filters), [sizes](benchmarks.md#w7-the-arms-the-placements-add-sizes) |

### Reading a count

Elapsed time agrees with the counts. On the quiet host every arm moved within its spread, W1's largest change being 0.872% against 3.026% (2 Dec 2026), so instructions gate a change and time checks them ([rows](benchmarks.md#elapsed-time-on-a-quiet-host)). A count of allocation-heavy code moved up to 4.8% between processes, and only glibc's per-thread malloc cache setting stopped it ([why](benchmarks.md#why-a-count-moves-between-runs)). The figures each placement is read against are from grippo at 07e00bcf (6 Dec 2026), starting at [the baselines](benchmarks.md#baselines-for-the-foundation-placements).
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

A stream plan that holds nothing between inputs runs a stateless kernel over the next one. LF and NUL find their delimiters 64 bytes a step and octet counting reads each count in place. A frame over the cap, cut short, malformed or not yet ended goes to the step machine, and so does every JSON and MessagePack split and every stream not in UTF-8.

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

`instr_json_frame` frames the corpus's syslog lines through `lf`, `nul` and `counted` (octet counting), and its JSON objects through `concat`, `seq` and `array`. Each arm runs through `frame`, which fills a `Vec`, and through `frame_each`, which hands each record to a closure. The hand loops are a `memchr` loop for LF, NUL and RS, a digit parse that skips each record unchecked for octet counting (`counted-hand`), serde_json's `StreamDeserializer` into `IgnoredAny` for `concat`, and a serde_json sequence visitor over `RawValue`s for `array`. Each hand loop is checked to end the same bytes grippo ends.

Instructions a record from `perf stat`, pinned to one core on the bench host, 3 repeats, 12 Dec 2026. A plain arm is a record a call with a new `FrameState`, `-reuse` a record a call with one state, and `-chunk` 320 records a call, divided by 320. "Before" is the build without the stream kernels:

On the bench host, 13 Dec 2026, the JSON splits beat serde_json 5.4 times for `concat` and 11 times for `array` in chunks. LF, NUL and octet counting cost 1.9, 1.9 and 2.1 times their hand loops in chunks and `seq` 7.6 times a `memchr` split at RS that never finds where a value ends. The JSON corpus holds fewer than 320 objects. A chunk repeats them. `seq-hand-chunk` instructions come from the pinned run. The `pointer` and json-file rows above didn't move.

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

## CSV and logfmt against what a developer would write

`instr_csv` reads the 16 corpus CSV files, each as its own stream with a header row. `instr_logfmt` reads the 25 corpus logfmt lines, one a call, and its `query` and `prometheus` arms read the WPT URL query strings with the corpus access logs' query strings, and the corpus Prometheus and OpenMetrics lines. Every arm sums the bytes of the values it reads.

Before any arm is counted, the examples hold grippo and the csv crate to the same values record by record. They hold grippo and the split that names fields to the same names and values on every line, and on five written lines with both quotes, quoted keys and tabs.

That split trims ASCII whitespace where the parser trims Unicode whitespace and doesn't repair broken UTF-8. It writes every bare key in line order, where the parser writes one last and only when the line gives it no value. No corpus line needs any of these and the check sets field order aside. The plain split keeps escapes and the regex skips bare keys (13 Dec 2026, bench host, 5 repeats, instruction spread under 0.01%):

| Arm | Instructions | Cycles |
| --- | --- | --- |
| grippo `CsvReader`, a pass of 557 records | 1,184,111 | 369,333 |
| csv crate `read_byte_record`, the same pass | 6,056,065 | 1,045,881 |
| grippo `Kv::logfmt`, a line | 3,989 | 810 |
| a hand-written split, a line | 2,051 | 707 |
| the same split naming each field to a sink, escapes undone | 3,007 | 890 |
| the regex crate's `captures_iter`, a line | 35,237 | 8,012 |

CSV runs 5.1x under the csv crate, because each header name is quoted once when the header is read rather than on every record. logfmt runs 8.8x under a regex. Against the split doing the same work it runs more instructions and fewer cycles: 3,989 instructions a line against 3,007 and 810 cycles against 890. logfmt reads a whole line on the general reading, with a substring search for each delimiter, where the pair reading above has its own scan for one-byte delimiters.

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

The benches above time one primitive. The `instr` bench in `crates/grippo-bench` counts the instructions of a whole application step on corpus data, so a change that moves cost between stages shows. Each workload is a Gungraun bench, and each arm a named id that runs one iteration `N` times under `perf stat -e instructions:u`. Only the bench call counts, so reading, building and freeing the setup drop out. The config sets `GLIBC_TUNABLES=glibc.malloc.tcache_count=4096`, because glibc's malloc cache moves a run's counts by about 3%. A bench reads the committed corpus from the directory `BENCH_FIXTURES` names, else the `corpus` bundle beside its executable, else the repo's `tests/corpus` when cargo started the bench. A run with none of these stops, and never reads the working directory. `GRIPPO_CORPUS` adds the local tier, and a run that sets it stops naming any file of the tier that the bench reads and is missing. Each row carries a fingerprint of the records its setup picked, in order, and a setup that picks none stops the run.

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

The gates: an always-on change adds at most 2% instructions a record on W1 and W5, and a default-on one needs 5% fewer on two of W2 to W4. A change from 2% to 5% ships with its capability-against-cost case in the PR. [Elapsed time on a quiet host](#elapsed-time-on-a-quiet-host) times the same loop, and [the scrub hot path against main](#the-scrub-hot-path) holds each scrub change to those gates.

## W1, a loader

JSON records of the logtriage, azure-activity-examples and cloudevents-audit sources, by field count and nested or flat. `typed` is a `serde_json` map a record, as a column loader holds a row, flushed every 10,000. `store` copies each record into the last 10,000.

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

Syslog lines from the logtriage and jc sources, each arm adding a step to the last: the line cut from a stream at its LF, the `syslog` parser, the message against 1,008 literals, five `has()` rules, and `Scrubber::bundled()` over the fields. The literals are words of other corpus sources, so a hit is the exception.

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

The worst JSON records of the corpus, by shape. `numbers` are the 16 with the most numbers for their bytes, into a byte count and into typed rows. `wide` are the 16 with the most fields, at least 100: `wide-fields` parses one into `Fields` and asks the kind of one value, an object, and `wide-json` asks the same of the raw JSON. `held-store` copies each into the last 10,000.

| Arm | Instructions a record, build host | Spread | Elapsed a record, quiet desktop | Spread |
| --- | --- | --- | --- | --- |
| numbers-count | 67,082 | 0.00% | 3,710.4 ns | 1.10% |
| numbers-typed | 190,176 | 0.02% | 20,388.1 ns | 0.51% |
| wide-fields | 192,454 | 0.00% | 13,296.6 ns | 1.38% |
| wide-json | 44,816 | 0.00% | 3,219.1 ns | 3.25% |
| held-store | 277,838 | 0.00% | 25,172.2 ns | 0.22% |

Reading one value from a wide record costs 4.3 times the instructions through `Fields` as from the raw JSON, and 4.1 times the time, since the parse writes every field first.

## Checking a record whole

A read of a raw JSON record stops at the value it finds. `Json::is_valid` checks the whole record, which a CEL filter runs under `Options::whole_record` and a layer cache runs from `LayerCache::checked`. `instr_open` puts the check beside the read: `json-wide` is the 16 widest W5 records, `json-mid` the widest of 12 to 18 fields as W1's flat15 reads them, and `xml` the W4 Sysmon events, read at one value and walked whole.

| Arm | Instructions a record, build host | Spread |
| --- | --- | --- |
| json-wide-find | 44,793 | 0.00% |
| json-wide-valid | 136,853 | 0.00% |
| json-mid-find | 4,928 | 0.00% |
| json-mid-valid | 18,910 | 0.00% |
| xml-find | 2,457 | 0.00% |
| xml-walk | 56,869 | 0.00% |

The check costs 3 to 4 times a read of one key, so it is off by default. A record that opens as an object is still checked to end as one, which reads the two ends only. No W3 to W5 arm opens a layer or checks a record, so the checks move none of their rows. XML has no check short of the walk, which is why a mounted XML document is still read in place.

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

## The scrub hot path

`crates/grippo/examples/instr_scrub.rs` runs `Scrubber::bundled()` over a clean 200 B and 1 KB JSON line, a 200 B line with one token, `scrub_text_with` on a plain 256 B line and on the same line ending in a URL (with no userinfo, with a user alone, with a user and password), and `Fields` scrubbing, clean and with a token. `fields-clone` is the copy `fields-secret` pays, and no scrub change touches it, so it shows what a binary's layout alone is worth. A scrub change is measured against main with the two binaries taking turns: instructions at 20,000 iterations, five repeats, then elapsed time, nine repeats after a 45 s warm-up. The always-on gate is 2% of main's instructions on every arm.

`crates/grippo/examples/instr_syslog.rs` reads syslog headers, one arm each: plain RFC 3164 and RFC 5424 with a PRI, the Cisco forms, Cisco-shaped headers with no Cisco evidence, PRI lines with no timestamp, and the no-PRI reader. A header change is measured against main with the two binaries taking turns, instructions at 300,000 iterations, five repeats. Against a reader without the Cisco forms, the default reader takes 4.8% fewer instructions on plain RFC 3164, 1.8% more on Cisco-shaped lines with no evidence and 1.7% more on lines with no timestamp. With `cisco: true` the same shaped lines take 7.1% more and the Cisco forms 48% more, because they read forms the other skips, so the Cisco forms are off by default (build host, 7 Dec 2026).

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

## Baselines for the foundation placements

The foundation work places typed values and field locations in several crates. Each placement is held to a gate: 5% or less of `instructions:u` on a row that never reads a typed value is always on, the always-on placements together stay within 5% on each such row, and none may make a row lose to its alternative. `cycles:u` and `branch-misses:u` sit beside the instruction count, and where cycles move the other way past their spread, the PR reports both.

These are the figures every placement is read against: grippo at 07e00bcf, the tip of `ga/integration` on 6 Dec 2026, with this change's `instr_w6`, `instr_w7` and `bench_optimised.py` added, on the 32-core build host, the release profile with the CPU flags and fat LTO, no PGO or BOLT. Each workload ran as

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
| W5 wide-fields | 165,673 | 68,970 | 1.99% | 165.1 | 0.416 |
| W5 wide-json | 44,791 | 14,358 | 6.88% | 30.1 | 0.321 |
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

Each source runs a `typed` arm, into the loader's typed row from a schema read off the records, and a `fields` arm, into `Fields` and then one numeric filter, `int(column)` above the column's median, on the first integer column that reads as a path.

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| W6 msgpack-typed | 48,351 | 31,600 | 5.91% | 58.1 | 0.654 |
| W6 msgpack-fields | 27,690 | 12,397 | 4.36% | 7.8 | 0.448 |
| W6 otlp-typed | 84,253 | 49,197 | 4.27% | 99.7 | 0.584 |
| W6 otlp-fields | 70,878 | 35,634 | 0.83% | 84.3 | 0.503 |

## W7, the arms the placements add: filters

`firstset-X` is a twelve-filter set whose first filter is true, run as one `ProgramSet`, which runs every filter. `firstloop-X` is the same twelve as separate programs run in order until one takes the record, which is the first-match call the set doesn't have yet. `numeric12-X` is twelve `int(column) >` filters on one integer column as one set. `sepN-X` is N of those filters, each its own program, so each reads the column for itself. X is raw JSON, `xml` or `Fields`, the record held outside the loop.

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

`big-syslog` is a syslog line whose message runs to 64 KB, parsed into `Fields`. `gzip-ndjson30` is a gzipped JSON record of 30 fields through `gzip > ndjson`. `short-count` and `short-fields` read the 64 shortest flat JSON lines of the corpus, because none runs to 64 bytes.

| Workload, arm | Instructions | Cycles | Cycles spread | Branch misses | Cycles an instruction |
| --- | --- | --- | --- | --- | --- |
| big-syslog | 4,684 | 1,968 | 4.51% | 0.3 | 0.420 |
| gzip-ndjson30 | 98,931 | 46,250 | 6.30% | 53.2 | 0.467 |
| short-count | 5,356 | 2,225 | 6.19% | 3.5 | 0.415 |
| short-fields | 7,900 | 3,660 | 2.95% | 4.2 | 0.463 |

`compile-routing` compiles one `ProgramSet` from every `path == "value"` rule of the corpus's JSON records whose value is printable ASCII that needs no escape. That's 632 rules. A set reads at most 64 paths, so the paths with the most distinct values are taken first, up to 60 with prefixes counted. It counts 4.79M instructions a compile (23.94M for 5, 32-core build host, 10 Dec 2026). `run` hands each arm's iteration back, and Gungraun drops a bench's result after the count stops, so the setup is freed outside it. That took 26,502 instructions (0.11%) off `compile-routing`.

The arms that need what the foundation work adds aren't here: the same calls through plain forms, a stage shared by the consumers of one record, and the threads bench's plain arms. They land with their placements, each with its control.

## Timestamps against the crates

A developer without grippo reads a timestamp with `jiff`, `chrono`, `time`, `speedate` or `httpdate`. `crates/grippo/benches/time_vs_crates.rs` times grippo's readers against them on 40 sets of stamps, and `crates/grippo/examples/instr_time.rs` counts the instructions. The instruction counts ran on a shared x86-64 build host, and the ns on the bench host, a quiet i7-1255U. The ns columns are from 12 Dec 2026, when the arms ran jiff 1.0.3, chrono 0.4.45, speedate 0.18.0 and httpdate 1.0.3, and from the build before the count kernels, the one-jump dispatch and the cold-path marks. So they read high on the rows whose count has fallen since. A `-` marks a row whose arms were written after the ns runs. The build is the default release build: fat LTO, one codegen unit, and `-C target-cpu=x86-64-v3` with PCLMULQDQ from `.cargo/config.toml`, the tuned build of the sections above.

Crate versions are from the lockfile: jiff 1.1.1, chrono 0.4.46 with chrono-tz 0.10.4, time 0.3.55, speedate 0.19.0 and httpdate 1.0.4. Every arm of a set reads one shared slice of stamps in order, a call each. Before anything is timed each arm is held to jiff's instant on every stamp, and an arm that reads one differently stops the run. The check is to the nanosecond except for three cases. `speedate` is held to the microsecond, because it truncates longer fractions. Every `epoch_float` arm is held to the microsecond and the hand reader to the millisecond.

- The stamps come from `tests/corpus` and the Elastic integration samples: 24 a set, or 20 for `http_date`. Twelve of the `java_z` stamps are corpus stamps with the zone swapped for `AEST`, `CEST` or `GMT`, and `epoch_float` is a corpus millisecond epoch over 1,000.
- The `invalid_` sets are corpus stamps with a day no month has, such as 29 Feb 2026 and 31 Nov. Every arm refuses every one, and the figure is the cost of refusing.
- `epoch_int`, `epoch_float` and the sets named for a unit give each arm the number a record already holds, and every arm holds the unit as data, as grippo holds it in its format. `parse_value` tests the format and the unit and builds the instant with jiff's constructor for seconds, milliseconds and microseconds. A float of seconds below 2^33 that is a decimal of up to 6 places is a count of microseconds, and a float of milliseconds with 3 places is a count of thousandths: one multiply, one `cvtsd2si` and one divide, and the divide is also the test that the double is that decimal. The size test on the rounded count is the constructor's range test, so jiff's own folds away. Nanoseconds and `Auto` are read in place too. A count none of them settles goes to the count kernel in a call that takes the number itself, and any other float is printed into a 32-byte buffer or split by the count kernel. The `value_` sets give `parse_value` the text of the stamp as a `Value::Str`. `grippo-reader_value` gives `TimeReader::read_value` the same number: the reader reads its first format once, when it is built, so a count reaches the count kernel with no format to test and no list to walk. `grippo-reader_typed` gives the number itself to the reader's typed entry, `read_number`.
- The `held_` sets give every arm the same `&Value` out of one `&[&Value]` slice, so no arm's call can see the value's kind. `held_mixed` alternates an integer and a float, and each crate's arm reads an integer as its integer arms do and a float as its float arms do.
- `epoch_s_frac` gives each arm the text of a count of seconds with a fraction. The crates parse it to an `f64` and round to the microsecond. grippo reads the whole part and the fraction as digit words, which is exact to the nanosecond.
- A typed count arm tests the unit in grippo's order: seconds, then milliseconds, then microseconds. The `epoch_int_auto` arms of every crate size the count as `Auto` does and then read it in the unit its size implies, so no arm of a row does less than another.
- Every `epoch_float` arm rounds the float to the microsecond, as a developer writes it. grippo reads the exact decimal the float prints and tests that the double is that decimal, which no other arm does.
- `speedate` has a fixed grammar, so it has an arm only where the text fits. Its default refuses a fraction past 6 digits, which 6 of the 24 `iso_offset` stamps and 8 of the 24 `iso_z` stamps have, so its arm truncates.
- `chrono` runs its format items built once, beside `parse_from_str`, and `time` runs its format description built once. Sets with a record zone add `chrono-tz`.
- Each instruction count runs in its own process, which builds only its own set's stamps, so an arm that allocates counts the same whatever other sets exist.

| Set | Stamps | grippo reader |
| --- | --- | --- |
| iso_offset | 24 | Iso(IsoProfile::GROK) |
| iso_z | 24 | Iso(IsoProfile::GROK) |
| ymd_hms_utc | 24 | Java pattern, and the strptime Jiff dialect |
| ymd_hms_sydney | 24 | Java pattern with TimeDefaults.zone Australia/Sydney, and the strptime Jiff dialect |
| syslog_noyear | 24 | TimeFormat::Syslog, and the Java pattern `MMM [ ]d HH:mm:ss`, with TimeDefaults.year |
| clf | 24 | TimeFormat::HttpDate, and the strptime Jiff dialect |
| http_date | 20 | TimeFormat::Rfc2822, on the IMF-fixdate text an HTTP header carries |
| epoch_s | 24 | TimeFormat::Epoch(EpochUnit::Seconds) |
| epoch_ms | 24 | TimeFormat::Epoch(EpochUnit::Millis) |
| splunk_n | 24 | strptime PercentN dialect, `%Y-%m-%dT%H:%M:%S.%3NZ` |
| java_z | 24 | Java pattern `yyyy-MM-dd HH:mm:ss z` |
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
| invalid_http_date | 20 | TimeFormat::Rfc2822 |

| Set | Arm | Instructions | ns, first run | ns, second run | Fewest instructions |
| --- | --- | --- | --- | --- | --- |
| iso_offset | grippo-iso-grok | 345 | 24 | 23 | yes |
| | jiff-1.1.1-timestamp | 753 | 42 | 42 | |
| | chrono-0.4.46-rfc3339 | 544 | 33 | 33 | |
| | time-0.3.55-rfc3339 | 446 | 22 | 22 | |
| | speedate-0.19.0 | 528 | 28 | 28 | |
| iso_z | grippo-iso-grok | 324 | 23 | 23 | yes |
| | jiff-1.1.1-timestamp | 708 | 42 | 42 | |
| | chrono-0.4.46-rfc3339 | 495 | 32 | 32 | |
| | time-0.3.55-rfc3339 | 404 | 20 | 20 | |
| | speedate-0.19.0 | 465 | 27 | 27 | |
| ymd_hms_utc | grippo-java | 245 | 23 | 23 | yes |
| | grippo-strptime-jiff | 245 | 23 | 23 | yes |
| | jiff-1.1.1-strtime | 1,301 | 75 | 75 | |
| | chrono-0.4.46-parse_from_str | 2,452 | 204 | 197 | |
| | chrono-0.4.46-items | 1,368 | 91 | 90 | |
| | time-0.3.55-description | 1,280 | 79 | 79 | |
| | speedate-0.19.0 | 373 | 23 | 23 | |
| ymd_hms_sydney | grippo-java | 506 | 44 | 44 | yes |
| | grippo-strptime-jiff | 506 | 45 | 45 | yes |
| | jiff-1.1.1-strtime | 1,456 | 96 | 96 | |
| | chrono-0.4.46-parse_from_str+chrono-tz-0.10.4 | 2,932 | 235 | 236 | |
| | chrono-0.4.46-items+chrono-tz-0.10.4 | 1,848 | 134 | 134 | |
| syslog_noyear | grippo-syslog | 224 | 22 | 22 | yes |
| | grippo-java | 238 | 25 | 25 | |
| | jiff-1.1.1-strtime | 1,060 | 67 | 62 | |
| | chrono-0.4.46-items | 1,185 | 77 | 79 | |
| clf | grippo-clf | 254 | 23 | 22 | yes |
| | grippo-strptime-jiff | 268 | 25 | 25 | |
| | jiff-1.1.1-strtime | 1,490 | 87 | 87 | |
| | chrono-0.4.46-parse_from_str | 2,933 | 245 | 246 | |
| | chrono-0.4.46-items | 1,649 | 118 | 118 | |
| | time-0.3.55-description | 1,675 | 111 | 111 | |
| http_date | grippo-rfc2822 | 305 | 23 | 23 | yes |
| | jiff-1.1.1-rfc2822 | 761 | 38 | 38 | |
| | chrono-0.4.46-rfc2822 | 1,588 | 103 | 103 | |
| | time-0.3.55-rfc2822 | 603 | 30 | 30 | |
| | httpdate-1.0.4 | 755 | 42 | 42 | |
| epoch_s | grippo-epoch | 154 | 16 | 16 | yes |
| | jiff-1.1.1-epoch | 181 | 10 | 10 | |
| | chrono-0.4.46-from_timestamp | 289 | 19 | 20 | |
| | time-0.3.55-epoch | 303 | 20 | 20 | |
| | speedate-0.19.0 | 483 | 28 | 28 | |
| epoch_ms | grippo-epoch | 163 | 22 | 22 | yes |
| | jiff-1.1.1-epoch | 224 | 13 | 13 | |
| | chrono-0.4.46-from_timestamp | 338 | 23 | 23 | |
| | time-0.3.55-epoch | 395 | 30 | 30 | |
| | speedate-0.19.0 | 528 | 33 | 33 | |
| splunk_n | grippo-percent-n | 334 | 27 | 27 | yes |
| | jiff-1.1.1-strtime | 1,694 | 95 | 95 | |
| | chrono-0.4.46-parse_from_str | 2,796 | 225 | 235 | |
| | chrono-0.4.46-items | 1,506 | 98 | 98 | |
| | time-0.3.55-description | 1,486 | 93 | 93 | |
| | speedate-0.19.0 | 460 | 26 | 26 | |
| java_z | grippo-java | 418 | 33 | 32 | yes |
| zone_rotating | grippo-java | 737 | 75 | 75 | yes |
| | jiff-1.1.1-strtime | 1,712 | 115 | 115 | |
| | chrono-0.4.46-parse_from_str+chrono-tz-0.10.4 | 3,035 | 237 | 237 | |
| zone_ignored | grippo-iso-grok | 658 | 53 | 53 | yes |
| | jiff-1.1.1-timestamp | 1,066 | 69 | 71 | |
| | chrono-0.4.46-rfc3339+chrono-tz-0.10.4 | 804 | 47 | 47 | |
| any_after_3 | grippo-parse_any | 1,330 | 84 | 85 | yes |
| | jiff-1.1.1-strtime | 3,420 | 375 | 374 | |
| | chrono-0.4.46-parse_from_str | 4,198 | 356 | 356 | |
| | time-0.3.55-description | 2,352 | 153 | 154 | |
| epoch_int | grippo-parse_value | 74.0 | - | - | |
| | grippo-reader_value | 72.0 | - | - | |
| | jiff-1.1.1-epoch | 69.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 176 | - | - | |
| | time-0.3.55-epoch | 190 | - | - | |
| | speedate-0.19.0 | 313 | - | - | |
| epoch_float | grippo-parse_value | 92.0 | - | - | |
| | grippo-reader_value | 91.0 | - | - | yes |
| | jiff-1.1.1-epoch | 91.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 200 | - | - | |
| | time-0.3.55-epoch | 240 | - | - | |
| | speedate-0.19.0 | 341 | - | - | |
| epoch_s_frac | grippo-epoch | 249 | - | - | yes |
| | jiff-1.1.1-epoch | 257 | - | - | |
| | chrono-0.4.46-from_timestamp | 365 | - | - | |
| | time-0.3.55-epoch | 405 | - | - | |
| epoch_int_ms | grippo-parse_value | 87.0 | - | - | |
| | grippo-reader_value | 83.0 | - | - | |
| | jiff-1.1.1-epoch | 82.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 193 | - | - | |
| | time-0.3.55-epoch | 253 | - | - | |
| | speedate-0.19.0 | 331 | - | - | |
| epoch_int_us | grippo-parse_value | 89.0 | - | - | |
| | grippo-reader_value | 82.0 | - | - | yes |
| | jiff-1.1.1-epoch | 84.0 | - | - | |
| | chrono-0.4.46-from_timestamp | 189 | - | - | |
| | time-0.3.55-epoch | 256 | - | - | |
| | speedate-0.19.0 | 332 | - | - | |
| epoch_int_ns | grippo-parse_value | 90.0 | - | - | |
| | grippo-reader_value | 79.0 | - | - | |
| | jiff-1.1.1-epoch | 78.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 187 | - | - | |
| | time-0.3.55-epoch | 205 | - | - | |
| | speedate-0.19.0 | 333 | - | - | |
| epoch_int_auto | grippo-parse_value | 104 | - | - | |
| | grippo-reader_value | 93.0 | - | - | yes |
| | jiff-1.1.1-epoch | 93.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 204 | - | - | |
| | time-0.3.55-epoch | 265 | - | - | |
| | speedate-0.19.0 | 342 | - | - | |
| epoch_uint_s | grippo-parse_value | 73.0 | - | - | |
| | grippo-reader_value | 74.0 | - | - | |
| | jiff-1.1.1-epoch | 69.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 176 | - | - | |
| | time-0.3.55-epoch | 190 | - | - | |
| | speedate-0.19.0 | 313 | - | - | |
| epoch_uint_ms | grippo-parse_value | 84.0 | - | - | |
| | grippo-reader_value | 84.0 | - | - | |
| | jiff-1.1.1-epoch | 82.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 193 | - | - | |
| | time-0.3.55-epoch | 253 | - | - | |
| | speedate-0.19.0 | 331 | - | - | |
| epoch_float_ms | grippo-parse_value | 94.0 | - | - | |
| | grippo-reader_value | 93.0 | - | - | yes |
| | jiff-1.1.1-epoch | 94.0 | - | - | |
| | chrono-0.4.46-from_timestamp | 203 | - | - | |
| | time-0.3.55-epoch | 243 | - | - | |
| | speedate-0.19.0 | 344 | - | - | |
| epoch_float_neg | grippo-parse_value | 92.0 | - | - | |
| | grippo-reader_value | 91.0 | - | - | yes |
| | jiff-1.1.1-epoch | 91.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 202 | - | - | |
| | time-0.3.55-epoch | 248 | - | - | |
| | speedate-0.19.0 | 351 | - | - | |
| value_iso | grippo-parse_value | 384 | - | - | yes |
| | jiff-1.1.1-timestamp | 753 | - | - | |
| | chrono-0.4.46-rfc3339 | 544 | - | - | |
| | time-0.3.55-rfc3339 | 446 | - | - | |
| | speedate-0.19.0 | 528 | - | - | |
| value_epoch | grippo-parse_value | 131 | - | - | yes |
| | grippo-reader_value | 133 | - | - | |
| | jiff-1.1.1-epoch | 181 | - | - | |
| | chrono-0.4.46-from_timestamp | 289 | - | - | |
| | time-0.3.55-epoch | 303 | - | - | |
| | speedate-0.19.0 | 483 | - | - | |
| held_int | grippo-parse_value | 85.0 | - | - | |
| | grippo-reader_value | 84.0 | - | - | |
| | jiff-1.1.1-epoch | 72.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 180 | - | - | |
| | time-0.3.55-epoch | 192 | - | - | |
| | speedate-0.19.0 | 323 | - | - | |
| held_int_ms | grippo-parse_value | 98.0 | - | - | |
| | grippo-reader_value | 95.0 | - | - | |
| | jiff-1.1.1-epoch | 85.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 200 | - | - | |
| | time-0.3.55-epoch | 258 | - | - | |
| | speedate-0.19.0 | 338 | - | - | |
| held_int_us | grippo-parse_value | 100 | - | - | |
| | grippo-reader_value | 94.0 | - | - | |
| | jiff-1.1.1-epoch | 87.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 196 | - | - | |
| | time-0.3.55-epoch | 261 | - | - | |
| | speedate-0.19.0 | 334 | - | - | |
| held_int_ns | grippo-parse_value | 101 | - | - | |
| | grippo-reader_value | 91.0 | - | - | |
| | jiff-1.1.1-epoch | 81.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 191 | - | - | |
| | time-0.3.55-epoch | 207 | - | - | |
| | speedate-0.19.0 | 345 | - | - | |
| held_int_auto | grippo-parse_value | 116 | - | - | |
| | grippo-reader_value | 105 | - | - | |
| | jiff-1.1.1-epoch | 97.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 212 | - | - | |
| | time-0.3.55-epoch | 270 | - | - | |
| | speedate-0.19.0 | 350 | - | - | |
| held_float | grippo-parse_value | 109 | - | - | |
| | grippo-reader_value | 105 | - | - | |
| | jiff-1.1.1-epoch | 94.0 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 203 | - | - | |
| | time-0.3.55-epoch | 242 | - | - | |
| | speedate-0.19.0 | 346 | - | - | |
| held_mixed | grippo-parse_value | 97.0 | - | - | |
| | grippo-reader_value | 94.5 | - | - | |
| | jiff-1.1.1-epoch | 85.5 | - | - | yes |
| | chrono-0.4.46-from_timestamp | 195 | - | - | |
| | time-0.3.55-epoch | 220 | - | - | |
| | speedate-0.19.0 | 330 | - | - | |
| invalid_iso | grippo-iso-grok | 134 | 15 | 15 | yes |
| | jiff-1.1.1-timestamp | 505 | 59 | 60 | |
| | chrono-0.4.46-rfc3339 | 180 | 8 | 8 | |
| | time-0.3.55-rfc3339 | 342 | 17 | 17 | |
| | speedate-0.19.0 | 232 | 10 | 10 | |
| invalid_form_iso | grippo-iso-grok | 65.0 | - | - | yes |
| | jiff-1.1.1-timestamp | 413 | - | - | |
| | chrono-0.4.46-rfc3339 | 89.0 | - | - | |
| | time-0.3.55-rfc3339 | 104 | - | - | |
| | speedate-0.19.0 | 140 | - | - | |
| invalid_ymd_hms | grippo-java | 180 | 34 | 33 | yes |
| | grippo-strptime-jiff | 180 | 34 | 34 | yes |
| | jiff-1.1.1-strtime | 1,664 | 161 | 161 | |
| | chrono-0.4.46-parse_from_str | 2,248 | 177 | 176 | |
| | chrono-0.4.46-items | 1,164 | 83 | 83 | |
| | time-0.3.55-description | 1,230 | 75 | 75 | |
| | speedate-0.19.0 | 232 | 10 | 10 | |
| invalid_syslog | grippo-syslog | 174 | 34 | 32 | yes |
| | grippo-java | 188 | 36 | 36 | |
| | jiff-1.1.1-strtime | 1,457 | 152 | 150 | |
| | chrono-0.4.46-items | 987 | 66 | 66 | |
| invalid_clf | grippo-clf | 203 | 32 | 31 | yes |
| | grippo-strptime-jiff | 217 | 35 | 34 | |
| | jiff-1.1.1-strtime | 2,057 | 210 | 208 | |
| | chrono-0.4.46-parse_from_str | 2,667 | 209 | 209 | |
| | chrono-0.4.46-items | 1,379 | 98 | 98 | |
| | time-0.3.55-description | 1,558 | 98 | 98 | |
| invalid_http_date | grippo-rfc2822 | 221 | 33 | 33 | yes |
| | jiff-1.1.1-rfc2822 | 1,032 | 103 | 105 | |
| | chrono-0.4.46-rfc2822 | 1,323 | 87 | 86 | |
| | time-0.3.55-rfc2822 | 500 | 25 | 25 | |
| | httpdate-1.0.4 | 626 | 36 | 36 | |

Every count is from the build of 17 Dec 2026.

- Instructions are perf `instructions:u` on the build host, pinned to one core and read as the slope over iterations, with a spread over 3 repeats of 0.03% or less. The ns columns are two Criterion runs on the bench host (12 Dec 2026, one P-core after a 45 s warm-up). The runs agree within 2 ns on every row under 100 ns bar one (5 ns), and within 4.5% on the rest, so read a gap under 5% as a tie.
- grippo's quickest reader takes the fewest instructions on 24 of the 39 sets with an alternative and ties on 3. The widest leads are `invalid_clf` (203 against 1,379), `clf` (254 against 1,490) and `invalid_syslog` (174 against 987). The narrowest is `epoch_float_ms` (93 against 94).
- jiff takes fewer on the other 12: `epoch_int` (72 against 69), `epoch_uint_s` (73 against 69), `epoch_int_ms` (83 against 82), `epoch_uint_ms` (84 against 82), `epoch_int_ns` (79 against 78), and the seven held sets, 7 to 12 behind. [Gates](#gates-and-where-grippo-still-loses) names the cause.
- A count row's reader arm is 3 over jiff's on `epoch_int`. Two are the stores of the `Value` the arm builds, which stay because the cold call can unwind and a `Value` has drop glue. The jump on the count unit costs 5 where jiff's test costs 3, and the window test on the count saves 1. `parse_value` takes 2 more, with its test that the format is a count.
- `grippo-reader_typed` builds no `Value`, so those two stores go: 1 to 4 fewer than `grippo-reader_value` on every count row. It ties jiff on `epoch_int_ms` and `epoch_int_ns` and takes fewer on every other count row but `epoch_int` and `epoch_uint_s` (71 against 69).
- `epoch_float`'s `parse_value` arm is 1 over jiff's and its reader arm level, and the reader arm has the same extras less the 12 instructions jiff spends rounding. `epoch_s_frac` reads the text as digit words in 114 instructions (`epoch_fraction`) behind the 45 of `read_epoch` that test its head, and 14 in jiff's `Timestamp::constant`, where jiff's arm is one `f64` parse. `invalid_form_iso` decodes the format's tag in 8 instructions because the entry tests for ISO and for a count, where a test for ISO alone is 3. A refused stamp has nothing to drop, which took 24 instructions off `invalid_form_iso` and 35 off each of `invalid_iso` and `invalid_ymd_hms` (Callgrind).
- By ns grippo is quicker on 8 of the 18 sets with an ns run and an alternative, ties on `ymd_hms_utc` and `splunk_n`, and an alternative is quicker on the other 8. The widest grippo leads are `any_after_3` (84 against 153 ns), `invalid_clf` (32 against 98) and `clf` (23 against 87). The widest losses are `invalid_ymd_hms` (34 against 10), `epoch_ms` (22 against 13) and `invalid_http_date` (33 against 25). `iso_offset` (24 against 22) and `iso_z` (23 against 20) trail `time` by 2 and 3 ns. The ns of `invalid_ymd_hms`, `invalid_iso` and `invalid_form_iso` are from before the `Copy` error.

The consumer's hand-written reader runs on every set except `epoch_float`, where it reads 1 of the 24 stamps a millisecond out. Its figure includes printing the instant as text, which the consumer's code does. On a yearless stamp it also reads the clock on every call, where every other arm takes the year once at setup. It isn't in the table above, and grippo's quickest reader beats it on every set.

| Set | Hand instructions | ns, first run | ns, second run | Hand instructions over grippo's fewest |
| --- | --- | --- | --- | --- |
| iso_offset | 4,716 | 381 | 380 | 13.7 |
| iso_z | 4,646 | 373 | 370 | 14.3 |
| ymd_hms_utc | 11,198 | 907 | 910 | 45.7 |
| ymd_hms_sydney | 14,108 | 1,132 | 1,132 | 27.9 |
| syslog_noyear | 15,904 | 1,286 | 1,283 | 71.1 |
| clf | 9,711 | 808 | 808 | 38.2 |
| http_date | 13,452 | 1,119 | 1,101 | 44.2 |
| epoch_s | 4,474 | 341 | 340 | 29.1 |
| epoch_ms | 4,436 | 328 | 333 | 27.2 |
| splunk_n | 12,992 | 1,062 | 1,063 | 38.8 |
| java_z | 23,492 | 1,938 | 1,940 | 56.2 |
| zone_rotating | 14,161 | 1,182 | 1,168 | 19.2 |
| zone_ignored | 5,975 | 477 | 477 | 9.1 |
| any_after_3 | 26,711 | 2,139 | 2,113 | 20.1 |
| epoch_int | 4,378 | 339 | 346 | 60.8 |
| invalid_iso | 8,641 | 709 | 712 | 64.3 |
| invalid_ymd_hms | 9,119 | 687 | 694 | 50.7 |
| invalid_syslog | 26,755 | 2,077 | 2,089 | 153.9 |
| invalid_clf | 11,028 | 850 | 840 | 54.4 |
| invalid_http_date | 11,931 | 916 | 932 | 53.9 |

Not run: the portable build and arm64.

## Metrics

With the `metrics` feature, `grippo_parse_tier_total{parser, tier}` counts each record a grok parser handled, by what decided it: `field` for the native steps, `regex` or `backtracking` for the regex. A pattern you expected to be native that shows up under `regex` is the one to look at: `Grok::explain` says why it stayed on the regex and what rewrite would lower it.

`GrokBuilder::shadow(n)` runs every `n`th line on the regex as well as the steps. `grippo_parse_shadow_disagree_total{parser}` counts a line where they disagree, which should never happen. Each sampled line is also timed both ways, and while the steps take more than twice the regex's time, averaged over 16 samples or more, the parser runs the regex first. The price can't see a line that hands over to the regex, and the shadow can.

[parse.md](parse.md) lists the driver's counters, and [strmatch.md](strmatch.md) the matcher's.

## Gates, and where grippo still loses

- grippo is at least as fast as what you'd otherwise use, on every job. A row where the alternative wins is a grippo problem, never a footnote.
- An always-on change adds at most 2% instructions on W1 and W5.
- A default-on change needs 5% fewer on two of W2 to W4.
- Between 2% and 5% it's a judgement call on what the change buys. Past 5% it's reworked or made opt-in.

`scripts/how_fast.py` counts grippo against what a developer would otherwise use, job by job. [benchmarks.md](benchmarks.md#against-what-youd-otherwise-use-job-by-job) has every average. Counted on a bench host (an Intel Core i7-1255U, one core pinned), release build with fat LTO, `x86-64-v3` and PCLMULQDQ, no PGO or BOLT, 5 repeats, 17 Dec 2026, revision 937ba5777. Rows dated earlier weren't run again. Every row below is a job where the alternative takes fewer instructions or less time than grippo.

| Job | What does better | The gap | Measured |
| --- | --- | --- | --- |
| Stream splits through `frame`: LF, NUL, octet-counted and RS-framed JSON | a hand-written `memchr` or digit loop | 1.9 to 7.6 times, but the loops fill no `Vec`, skip grippo's checks, and the RS loop finds no value's end. Matched for work, grippo wins in chunks and takes 1.3 to 1.4 times a record a call (LF 0.733, NUL 0.786, counted 0.724) | how fast, 17 Dec 2026 |
| MessagePack split | a hand-written marker walk on rmp | 1.7 times the instructions a record a call through `frame_each` (0.577). In chunks grippo takes fewer | how fast, 17 Dec 2026 |
| W3C against a hand split | a hand-written split | grippo 5% more cycles (0.95), 4% fewer instructions | how fast, 17 Dec 2026 |
| Protobuf (OTLP logs) | prost-reflect | grippo 4% more cycles (0.96), 1% fewer instructions | how fast, 17 Dec 2026 |
| Epoch times | jiff | 9% more instructions on an integer and 4% on a float. `parse_value` reads a `Value` under a format chosen at run time, which jiff's arm doesn't | how fast, 17 Dec 2026 |
| Epoch counts through `parse_value`, a held value or the typed reader | jiff | `parse_value` up to 12 more instructions on the count rows, the held rows 7 to 12 more (`held_int` 84 against 72), `reader_typed` 2 more on `epoch_int` and `epoch_uint_s`. The cause is the format test, the two stores of a `Value` the call can unwind past, and the 5 registers the string path makes every kind save | instr_time, 17 Dec 2026 |
| Timestamps by elapsed time | jiff, `time`, `speedate` | an alternative is quicker on 8 of 18 sets, `invalid_ymd_hms` 34 against 10 ns, `epoch_ms` 22 against 13, `invalid_http_date` 33 against 25. `iso_offset` and `iso_z` trail `time` by 2 and 3 ns | timestamps, 12 Dec 2026, bench host |
| A device read | ua-parser | grippo 5% more (0.951) | how fast, 17 Dec 2026 |
| 32 words then `=\d+`, and a 2-word case-insensitive miss | a regex alternation | grippo 0.5% and 0.1% more (0.995 and 0.999) | how fast, 17 Dec 2026 |
| A lowered CEL `==` | a hand-written sonic-rs read and compare | 1.34 times the instructions (1,134 against 849 on a 64-byte record) and 1.1 to 1.2 times the time | first match and one `==`, 11 Dec 2026 and 6 Dec 2026 |
| A cold PCRE kv regex on one firewall line | the regex crate | 1.72 times the instructions (763K against 443K). Building it alone is 1.93 times (661K against 342K) | building on demand, 17 Dec 2026 |
| A grok miss | the regex crate's `captures_read` | `captures_read` takes 3 to 40% less time and 3 to 28% fewer instructions unanchored, and 4 to 31% less time anchored. Anchored instruction counts show grippo ahead (166 to 332 against 335 to 481), so the time rows are due a re-time | the crates tables, 6 Dec 2026 |
| A firewall grok hit on the portable build | the grok crate | grippo 1.5% more (1,390 against 1,369 ns) | the crates tables, 6 Dec 2026 |
| A flow pair grok hit | DFA plus PCRE2-JIT | grippo 1.22 times (371 against 303 ns) | grok against PCRE2-JIT |
| A firewall deny line on real lines | DFA plus PCRE2-JIT | grippo 1.53 times (1,303 against 853 ns a line) | grok against PCRE2-JIT |
| A grok line that matches by its second branch | the regex | grippo 1.5 times (20.6 against 13.8 us at 256 B) | grok against PCRE2-JIT, 29 Nov 2026 |
| A grok line the steps give up on after the DFA found it | the regex | grippo about 1.5 times | grok against PCRE2-JIT, 29 Nov 2026 |
| An early grok miss | regexr | regexr rejects it in 17 to 26 ns, quicker than grippo's steps | grok against PCRE2-JIT, 27 Nov 2026 |
| Compiled stock formats on hits | PCRE2-JIT run alone | grippo 1.29, 1.12 and 2.17 times (access log, syslog, firewall) | compiled stock formats, 28 Nov 2026 |
| A compiled syslog late miss | DFA plus PCRE2-JIT | grippo 12% more (37 against 33 ns) | compiled stock formats, 28 Nov 2026 |
| The `xml` parser, fields written | quick-xml's bare events, xmlparser and simdxml | grippo 1.35 times quick-xml's time at 1 KB (252.0 against 187.0 us a pass of 100), 1.2 times xmlparser and 1.12 times simdxml, and 1.53 times simdxml at 4 KB. They write no fields | XML readers compared, 30 Nov 2026 |
| JSON splits | a memchr split that finds line ends only | grippo 1.8 to 5.5 GiB/s against 21.7 to 22.7, and LF 13.7 against 21.7 | framing JSON, 8 Dec 2026 |

INI, TOML, MessagePack and protobuf cost within 5% of the crates grippo reads them with, from 0.04% fewer instructions on TOML to 4.4% on MessagePack.

