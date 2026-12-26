# 0.5.11 against 0.5.10

**0.5.11 takes fewer instructions than 0.5.10 on 663 of its 1,652 bench rows and more on 50. The rest are within 2%. On 199 of the 715 rows that race an alternative, the alternative takes fewer.**

Both releases ran one set of bench code and inputs, built in one directory on one host. The build is the release profile with fat LTO, `-C target-cpu=x86-64-v3` and PCLMULQDQ. glibc malloc ran with `tcache_count=4096`.

A figure is `instructions:u` an iteration. Most rows leave out the first fifth of their iterations as a warm-up. A `W` row warms up in its setup, outside the count. A `-first` row is the first call of a fresh process.

76 rows have no 0.5.10 figure: it can't run instr_extend, instr_regex, instr_text_jobs, and it doesn't give this release's answer on W4/all, W4/mask, W4/scoped, W4/scrub, instr_detect/cef-split. 1,554 more rows run another engine alone and 54 of them moved by over 2%. The 7 control arms, a clone of one record each, moved by +0.9% at most (W5).

See [every row but the controls](data/release-speed.tsv) with its [tier](strmatch.md#tiers), its allocations and its alternative where the bench reports them, and [the jobs an alternative wins](performance.md#where-alternatives-win).

## Whole workloads

W1 is a loader, W2 a transform, W3 a receiver, W4 an agent, W5 hostile records, W6 binary records and W7 filters, sizes and first calls. See [what each one runs](benchmarks.md#whole-workloads-in-instructions).

<details>
<summary>Every workload with a figure on both releases</summary>

| Workload | 0.5.10 [instructions] | 0.5.11 [instructions] | Change [%] |
| --- | ---: | ---: | ---: |
| W1/flat15-count | 64,237 | 40,441 | -37.0 |
| W1/flat15-fields | 86,841 | 62,737 | -27.8 |
| W1/flat15-store | 107,787 | 84,022 | -22.0 |
| W1/flat15-typed | 216,732 | 189,963 | -12.4 |
| W1/flat30-count | 113,317 | 75,196 | -33.6 |
| W1/flat30-fields | 153,241 | 111,045 | -27.5 |
| W1/flat30-store | 185,287 | 144,785 | -21.9 |
| W1/flat30-typed | 392,976 | 343,249 | -12.7 |
| W1/nested15-count | 14,011,660 | 8,092,760 | -42.2 |
| W1/nested15-fields | 20,245,799 | 14,383,597 | -29.0 |
| W1/nested15-store | 24,716,923 | 18,756,881 | -24.1 |
| W1/nested15-typed | 48,413,711 | 42,623,777 | -12.0 |
| W2/all | 235,769,882 | 216,322,679 | -8.2 |
| W2/conditions | 136,312,793 | 124,275,501 | -8.8 |
| W2/convert | 113,770,484 | 107,314,755 | -5.7 |
| W2/date | 115,467,874 | 113,516,646 | -1.7 |
| W2/grok | 87,094,772 | 85,103,450 | -2.3 |
| W2/gsub | 129,600,396 | 124,664,230 | -3.8 |
| W3/frame | 233,689 | 224,017 | -4.1 |
| W3/has | 11,459,791 | 10,225,832 | -10.8 |
| W3/literals | 5,873,087 | 5,967,623 | +1.6 |
| W3/parse | 3,770,862 | 3,823,014 | +1.4 |
| W3/scrub | 84,414,305 | 80,334,175 | -4.8 |
| W3/scrub-coloured | 127,261,348 | 89,783,723 | -29.4 |
| W4/copy | 936,881 | 936,833 | 0.0 |
| W4/filters | 405,526,219 | 389,903,429 | -3.9 |
| W5/held-store | 211,144 | 156,775 | -25.7 |
| W5/numbers-count | 80,063 | 45,233 | -43.5 |
| W5/numbers-typed | 260,832 | 227,078 | -12.9 |
| W5/wide-fields | 191,736 | 136,899 | -28.6 |
| W5/wide-json | 32,422 | 32,456 | +0.1 |
| W6/msgpack-fields | 103,814 | 100,744 | -3.0 |
| W6/msgpack-typed | 225,797 | 221,002 | -2.1 |
| W6/otlp-fields | 123,951 | 111,964 | -9.7 |
| W6/otlp-typed | 147,744 | 136,480 | -7.6 |
| W7/big-syslog | 4,397 | 4,390 | -0.2 |
| W7/compile-routing | 9,697,615 | 8,627,444 | -11.0 |
| W7/firstcall-fields | 2,007 | 1,642 | -18.2 |
| W7/firstcall-json | 6,559 | 6,739 | +2.7 |
| W7/firstcall-xml | 3,391 | 3,673 | +8.3 |
| W7/firstloop-fields | 1,861 | 1,371 | -26.3 |
| W7/firstloop-json | 668 | 647 | -3.1 |
| W7/firstloop-xml | 2,846 | 2,850 | +0.2 |
| W7/firstset-fields | 20,043 | 13,277 | -33.8 |
| W7/firstset-json | 7,453 | 7,610 | +2.1 |
| W7/firstset-xml | 28,088,454 | 27,344,654 | -2.6 |
| W7/gzip-ndjson30 | 469,429 | 429,983 | -8.4 |
| W7/numeric12-fields | 134,483 | 128,596 | -4.4 |
| W7/numeric12-json | 161,579 | 159,145 | -1.5 |
| W7/numeric12-xml | 46,655,531 | 44,318,418 | -5.0 |
| W7/rowsfirst-fields | 21,352 | 18,258 | -14.5 |
| W7/rowsfirst-json | 12,887 | 12,739 | -1.1 |
| W7/rowslast-fields | 27,555 | 22,548 | -18.2 |
| W7/rowslast-json | 38,737 | 39,903 | +3.0 |
| W7/sep1-fields | 37,598 | 27,118 | -27.9 |
| W7/sep1-json | 86,662 | 86,107 | -0.6 |
| W7/sep1-xml | 11,689,915 | 11,569,612 | -1.0 |
| W7/sep2-fields | 74,442 | 53,519 | -28.1 |
| W7/sep2-json | 172,622 | 171,497 | -0.7 |
| W7/sep2-xml | 23,214,003 | 22,966,367 | -1.1 |
| W7/sep4-fields | 148,222 | 106,397 | -28.2 |
| W7/sep4-json | 344,542 | 342,277 | -0.7 |
| W7/sep4-xml | 46,304,350 | 45,790,000 | -1.1 |
| W7/sep8-fields | 295,706 | 212,029 | -28.3 |
| W7/sep8-json | 688,382 | 683,837 | -0.7 |
| W7/sep8-xml | 92,388,736 | 91,373,789 | -1.1 |
| W7/short-count | 320,535 | 176,804 | -44.8 |
| W7/short-fields | 424,848 | 279,287 | -34.3 |

</details>

## By bench

<details>
<summary>Every bench with a figure on both releases, largest first</summary>

| Bench | Rows [n] | Fewer [n] | More [n] | Median change [%] |
| --- | ---: | ---: | ---: | ---: |
| instr_find_agree | 296 | 42 | 0 | -0.5 |
| instr_strmatch | 228 | 66 | 3 | -0.1 |
| instr_real | 140 | 81 | 5 | -2.2 |
| instr_paths_small | 138 | 25 | 0 | -0.9 |
| instr_time | 130 | 30 | 3 | 0.0 |
| instr_json_frame | 101 | 44 | 5 | -1.0 |
| instr_scrub | 64 | 54 | 5 | -17.9 |
| instr_set | 61 | 50 | 0 | -4.1 |
| instr_grok_list | 58 | 30 | 5 | -2.3 |
| instr_strmatch_set | 56 | 48 | 8 | -50.0 |
| vs_crates | 36 | 25 | 0 | -3.1 |
| W7 | 33 | 17 | 4 | -2.6 |
| instr_detect | 28 | 10 | 0 | -1.1 |
| instr_json_write | 18 | 16 | 0 | -20.7 |
| instr_xml_repeats | 18 | 12 | 0 | -8.9 |
| instr_fields | 16 | 5 | 0 | -0.5 |
| instr_cel_time | 15 | 8 | 0 | -2.2 |
| instr_xml_reads | 14 | 6 | 0 | -1.8 |
| instr_digits | 13 | 0 | 0 | 0.0 |
| W1 | 12 | 12 | 0 | -25.8 |
| instr_int | 12 | 11 | 0 | -6.7 |
| instr_lines | 12 | 8 | 0 | -46.7 |
| instr_pairs | 11 | 4 | 2 | 0.0 |
| instr_one | 10 | 5 | 0 | -2.4 |
| instr_fields_json | 9 | 3 | 0 | -0.4 |
| instr_hostile | 8 | 2 | 0 | -0.1 |
| instr_ipset | 8 | 0 | 0 | 0.0 |
| instr_syslog | 8 | 0 | 0 | 0.0 |
| instr_xml_fields | 8 | 2 | 1 | +0.6 |
| instr_open | 7 | 4 | 1 | -3.3 |
| W2 | 6 | 5 | 0 | -4.7 |
| W3 | 6 | 4 | 0 | -4.5 |
| instr_line_end_d | 6 | 0 | 4 | +4.7 |
| instr_literalset | 6 | 0 | 2 | +1.0 |
| instr_msgpack_frame | 6 | 5 | 0 | -10.7 |
| W5 | 5 | 4 | 0 | -25.7 |
| instr_csv | 5 | 5 | 0 | -32.7 |
| instr_w3c | 5 | 3 | 0 | -4.0 |
| W6 | 4 | 4 | 0 | -5.3 |
| instr_logfmt | 4 | 3 | 0 | -3.4 |
| instr_protobuf | 4 | 2 | 0 | -6.9 |
| instr_tokio | 4 | 2 | 0 | -1.8 |
| instr_cel_parse | 3 | 0 | 2 | +3.3 |
| instr_cri | 3 | 0 | 0 | 0.0 |
| instr_ua | 3 | 2 | 0 | -13.9 |
| W4 | 2 | 1 | 0 | -1.9 |
| instr_http | 2 | 2 | 0 | -13.4 |
| instr_ini | 2 | 0 | 0 | -0.4 |
| instr_msgpack | 2 | 1 | 0 | -10.0 |
| instr_msgpack_sniff | 2 | 0 | 0 | 0.0 |
| instr_text | 2 | 0 | 0 | 0.0 |
| instr_toml | 2 | 0 | 0 | -0.9 |

</details>

## Rows that take more

These take over 2% more, tested before rounding. A row has a reason where it is over the speed gate's 5%.

<details>
<summary>50 rows, largest first</summary>

| Row | Why | 0.5.10 [instructions] | 0.5.11 [instructions] | Change [%] |
| --- | --- | ---: | ---: | ---: |
| instr_strmatch_set/build-wide-1000 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 13,400 lines | 23,388,020 | 52,393,358 | +124.0 |
| instr_strmatch_set/build-open-5 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 17,000 lines | 6,892,988 | 11,889,298 | +72.5 |
| instr_strmatch_set/build-open-100 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 1,400 lines | 27,528,356 | 46,356,983 | +68.4 |
| instr_strmatch_set/build-open-20 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 2,300 lines | 8,258,985 | 13,526,764 | +63.8 |
| instr_strmatch_set/build-agents-20 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 860 lines | 1,065,117 | 1,734,366 | +62.8 |
| instr_strmatch_set/build-agents-2 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 1,100 lines | 569,025 | 893,255 | +57.0 |
| instr_strmatch_set/build-agents-5 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 460 lines | 841,734 | 1,218,586 | +44.8 |
| instr_strmatch_set/build-agents-100 | one engine over all the patterns is built beside each pattern's own, so a line is read once, and `find` pays the build back within 570 lines | 11,582,495 | 16,604,192 | +43.4 |
| instr_real/sshd/miss@zenodo-20001206-x/grippo | the combined DFA is asked once whether any pattern takes the line, and a miss stays under a `RegexSet`, while the lines a pattern takes cost 20% fewer instructions | 255 | 311 | +22.0 |
| instr_real/sshd/miss@sotm34/grippo | the combined DFA is asked once whether any pattern takes the line, and a miss stays under a `RegexSet`, while the lines a pattern takes cost 20% fewer instructions | 264 | 320 | +21.2 |
| instr_real/sshd/miss@secrepo/grippo | the combined DFA is asked once whether any pattern takes the line, and a miss stays under a `RegexSet`, while the lines a pattern takes cost 20% fewer instructions | 267 | 323 | +21.0 |
| instr_real/sshd/miss/grippo | the combined DFA is asked once whether any pattern takes the line, and a miss stays under a `RegexSet`, while the lines a pattern takes cost 20% fewer instructions | 284 | 340 | +19.9 |
| instr_real/sshd/miss@zenodo-20001206-y/grippo | the combined DFA is asked once whether any pattern takes the line, and a miss stays under a `RegexSet`, while the lines a pattern takes cost 20% fewer instructions | 409 | 467 | +14.2 |
| W7/firstcall-xml | a read below a place first checks that an element's tag ends there | 3,391 | 3,673 | +8.3 |
| instr_grok_list/list-access-tagged | a list asks one search of every pattern at once whether any takes the line, on one line in 32 where most lines match, and a line none takes stops there: a missed sshd line takes 340 instructions with that search and 806 without it, and less time than on a `RegexSet` | 12,615 | 13,652 | +8.2 |
| instr_strmatch/x-empty-captures-count | counting a pattern that can match empty text now asks before each search whether a match may start inside a character | 18,237 | 19,653 | +7.8 |
| instr_grok_list/list-ten-short | a list asks one search of every pattern at once whether any takes the line, on one line in 32 where most lines match, and a line none takes stops there: a missed sshd line takes 340 instructions with that search and 806 without it, and less time than on a `RegexSet` | 2,554 | 2,737 | +7.2 |
| instr_strmatch/x-byte-count | counting takes 16 instructions more a call, where a loop over the same matches takes 14 fewer | 275 | 291 | +5.8 |
| instr_line_end_d/d47-java | `find` and `find_iter` share one search, which takes about 35 instructions more to reach on these 27 short strings | 16,275 | 17,221 | +5.8 |
| instr_line_end_d/d47-pcre | `find` and `find_iter` share one search, which takes about 35 instructions more to reach on these 27 short strings | 16,275 | 17,221 | +5.8 |
| instr_line_end_d/d27-pcre | `find` and `find_iter` share one search, which takes about 35 instructions more to reach on these 27 short strings | 16,969 | 17,913 | +5.6 |
| instr_literalset/new/few_boundary | matches come as the text is read, where 0.5.10 found and sorted them all before the first | 2,363 | 2,485 | +5.2 |
| instr_strmatch/x-empty-count | counting a pattern that can match empty text now asks before each search whether a match may start inside a character | 17,549 | 18,438 | +5.1 |
| instr_scrub/json1k-clean |  | 113,681 | 119,199 | +4.9 |
| instr_pairs/sd |  | 1,244 | 1,296 | +4.2 |
| instr_json_frame/array@suricata-chunk |  | 276,260 | 287,477 | +4.1 |
| instr_time/epoch_int_auto/grippo-parse_value-abort |  | 99 | 103 | +4.0 |
| instr_time/invalid_syslog/grippo-syslog |  | 175 | 182 | +4.0 |
| instr_grok_list/grippo-miss |  | 577 | 599 | +3.9 |
| instr_line_end_d/d27-java |  | 18,517 | 19,222 | +3.8 |
| instr_time/invalid_syslog/grippo-java |  | 189 | 196 | +3.7 |
| instr_pairs/sd-none |  | 744 | 772 | +3.7 |
| instr_cel_parse/grippo |  | 105,952,906 | 109,521,851 | +3.4 |
| instr_scrub/fields-clean |  | 37,380 | 38,625 | +3.3 |
| instr_cel_parse/refuse |  | 9,561,238 | 9,877,367 | +3.3 |
| instr_literalset/new/few |  | 577 | 596 | +3.3 |
| instr_json_frame/array-chunk |  | 340,494 | 351,096 | +3.1 |
| W7/rowslast-json |  | 38,737 | 39,903 | +3.0 |
| instr_xml_fields/docs-tojson |  | 586,610 | 604,009 | +3.0 |
| instr_open/xml-walk |  | 59,520 | 61,275 | +2.9 |
| W7/firstcall-json |  | 6,559 | 6,739 | +2.7 |
| instr_scrub/fields-secret |  | 54,179 | 55,665 | +2.7 |
| instr_json_frame/concat@suricata-chunk |  | 264,219 | 271,406 | +2.7 |
| instr_scrub/json200-clean |  | 26,299 | 26,952 | +2.5 |
| instr_json_frame/seq-chunk |  | 358,136 | 366,956 | +2.5 |
| instr_scrub/json200-secret |  | 40,006 | 40,974 | +2.4 |
| instr_grok_list/cold-foreign-combinedapache |  | 13,695,453 | 14,022,513 | +2.4 |
| instr_grok_list/cold-foreign-httpderrorlog |  | 23,305,201 | 23,837,784 | +2.3 |
| W7/firstset-json |  | 7,453 | 7,610 | +2.1 |
| instr_json_frame/concat-chunk |  | 328,452 | 335,025 | +2.0 |

</details>

## Rows an alternative wins

These are the rows the benches pair with an alternative that does the same job.

<details>
<summary>199 rows, largest first</summary>

| Row | Alternative | grippo [instructions] | Alternative [instructions] | grippo over it [%] |
| --- | --- | ---: | ---: | ---: |
| instr_grok_list/cold-foreign-syslogline-first | cold-foreign-syslogline-regex-first | 20,095,289 | 4,339,512 | +363.1 |
| instr_grok_list/cold-foreign-syslogline | cold-foreign-syslogline-regex | 14,498,409 | 4,364,037 | +232.2 |
| instr_grok_list/cold-foreign-combinedapache-anchored-first | cold-foreign-combinedapache-anchored-regex-first | 20,750,668 | 6,778,521 | +206.1 |
| instr_grok_list/cold-foreign-httpderrorlog-anchored-first | cold-foreign-httpderrorlog-anchored-regex-first | 35,266,360 | 14,111,942 | +149.9 |
| instr_grok_list/cold-foreign-combinedapache-anchored | cold-foreign-combinedapache-anchored-regex | 16,831,069 | 6,780,224 | +148.2 |
| instr_grok_list/cold-foreign-httpderrorlog-anchored | cold-foreign-httpderrorlog-anchored-regex | 32,665,594 | 13,838,872 | +136.0 |
| instr_real/words/lfi-os-files/access@zenodo-20001206-y/grippo | words/lfi-os-files/access@zenodo-20001206-y/regex | 3,989 | 1,928 | +106.9 |
| instr_real/words/restricted-files/access@zenodo-20001206-y/grippo | words/restricted-files/access@zenodo-20001206-y/regex | 3,990 | 1,929 | +106.8 |
| instr_real/words/lfi-os-files/access@zenodo-20001206-x/grippo | words/lfi-os-files/access@zenodo-20001206-x/regex | 3,977 | 1,952 | +103.7 |
| instr_real/words/restricted-files/access@zenodo-20001206-x/grippo | words/restricted-files/access@zenodo-20001206-x/regex | 3,958 | 1,952 | +102.8 |
| instr_strmatch_set/build-wide-1000 | build-wide-1000-each | 52,393,358 | 26,672,151 | +96.4 |
| instr_real/words/lfi-os-files/access@sotm34/grippo | words/lfi-os-files/access@sotm34/regex | 2,697 | 1,377 | +95.9 |
| instr_grok_list/cold-foreign-combinedapache-first | cold-foreign-combinedapache-regex-first | 18,164,711 | 9,499,636 | +91.2 |
| instr_grok_list/cold-foreign-httpderrorlog-first | cold-foreign-httpderrorlog-regex-first | 26,489,398 | 14,333,639 | +84.8 |
| instr_json_frame/lf-ndjson-each-reuse | lf-ndjson-memchr | 315 | 175 | +80.1 |
| instr_real/words/restricted-files/access/grippo | words/restricted-files/access/regex | 3,606 | 2,003 | +80.0 |
| instr_grok_list/cold-list-first | cold-list-regex-first | 21,247,749 | 12,370,546 | +71.8 |
| instr_grok_list/cold-foreign-httpderrorlog | cold-foreign-httpderrorlog-regex | 23,837,784 | 14,044,788 | +69.7 |
| instr_grok_list/cold-list | cold-list-regex | 19,351,996 | 11,910,353 | +62.5 |
| instr_strmatch_set/find-iter-agents-2-hit | find-iter-agents-2-hit-each | 1,945 | 1,208 | +61.0 |
| instr_grok_list/cold-foreign-combinedapache | cold-foreign-combinedapache-regex | 14,022,513 | 8,871,776 | +58.1 |
| instr_msgpack_frame/split-each-reuse | marker | 412 | 281 | +46.6 |
| instr_json_frame/counted-each-reuse | counted-hand-checked | 151 | 110 | +38.2 |
| instr_strmatch_set/build-agents-100 | build-agents-100-joined | 16,604,192 | 12,185,584 | +36.3 |
| instr_json_frame/lf-each-reuse | lf-memchr | 185 | 136 | +35.9 |
| instr_json_frame/lf@syslog-each-reuse | lf@syslog-memchr | 179 | 132 | +35.2 |
| instr_strmatch_set/find-iter-open-5-hit | find-iter-open-5-hit-each | 4,278 | 3,275 | +30.7 |
| instr_json_frame/nul-each-reuse | nul-memchr | 178 | 137 | +29.5 |
| instr_set/first/hit_first | short/hit_first | 1,588 | 1,235 | +28.6 |
| instr_grok_list/cold-5424-stray-first | cold-5424-stray-regex-first | 6,797,108 | 5,402,615 | +25.8 |
| instr_grok_list/cold-5424-stray | cold-5424-stray-regex | 6,791,842 | 5,402,062 | +25.7 |
| instr_strmatch_set/build-open-20 | build-open-20-joined | 13,526,764 | 10,844,612 | +24.7 |
| instr_strmatch_set/build-open-5 | build-open-5-joined | 11,889,298 | 9,564,905 | +24.3 |
| instr_strmatch_set/build-open-100 | build-open-100-joined | 46,356,983 | 37,324,086 | +24.2 |
| instr_real/regex/path/access@zenodo-20001206-y/grippo | regex/path/access@zenodo-20001206-y/regex | 5,179 | 4,264 | +21.5 |
| instr_time/epoch_int_auto/grippo-parse_value-abort | epoch_int_auto/jiff-1.1.1-epoch | 103 | 85 | +21.2 |
| instr_one/suricata@bots-v1/lowered | suricata@bots-v1/hand | 2,985 | 2,464 | +21.1 |
| instr_real/regex/path/syslog@sotm34/grippo | regex/path/syslog@sotm34/regex | 436 | 364 | +19.6 |
| instr_time/epoch_int_auto/grippo-parse_value | epoch_int_auto/jiff-1.1.1-epoch | 101 | 85 | +18.8 |
| instr_real/regex/logfmt-general/syslog@secrepo/grippo | regex/logfmt-general/syslog@secrepo/regex | 323 | 273 | +18.6 |
| instr_time/held_int_auto/grippo-parse_value | held_int_auto/jiff-1.1.1-epoch | 104 | 88 | +18.2 |
| instr_real/regex/path/access@sotm34/grippo | regex/path/access@sotm34/regex | 3,826 | 3,241 | +18.0 |
| instr_strmatch_set/find-iter-agents-5-hit | find-iter-agents-5-hit-each | 2,571 | 2,178 | +18.0 |
| instr_real/regex/path/access/grippo | regex/path/access/regex | 5,024 | 4,264 | +17.8 |
| instr_set/first/ecs_fault | many/ecs_fault | 30,935 | 26,512 | +16.7 |
| instr_set/set/ecs_fault | many/ecs_fault | 30,915 | 26,512 | +16.6 |
| instr_real/regex/logfmt-string/syslog@zenodo-20001206-x/grippo | regex/logfmt-string/syslog@zenodo-20001206-x/regex | 371 | 320 | +15.9 |
| instr_time/held_int_ns/grippo-parse_value | held_int_ns/jiff-1.1.1-epoch | 90 | 78 | +15.4 |
| instr_time/epoch_int_ns/grippo-parse_value | epoch_int_ns/jiff-1.1.1-epoch | 86 | 75 | +14.7 |
| instr_real/regex/path/syslog/grippo | regex/path/syslog/regex | 669 | 589 | +13.7 |
| instr_strmatch_set/build-agents-20 | build-agents-20-each | 1,734,366 | 1,526,090 | +13.6 |
| instr_time/epoch_int_ns/grippo-parse_value-abort | epoch_int_ns/jiff-1.1.1-epoch | 85 | 75 | +13.3 |
| instr_real/regex/path/syslog@zenodo-20001206-y/grippo | regex/path/syslog@zenodo-20001206-y/regex | 775 | 690 | +12.3 |
| instr_real/regex/path/syslog@zenodo-20001206-x/grippo | regex/path/syslog@zenodo-20001206-x/regex | 1,130 | 1,013 | +11.6 |
| instr_real/regex/path/access@zenodo-18895701/grippo | regex/path/access@zenodo-18895701/regex | 5,797 | 5,260 | +10.2 |
| instr_time/held_float/grippo-parse_value | held_float/jiff-1.1.1-epoch | 100 | 91 | +9.9 |
| instr_real/regex/logfmt-general/access@zenodo-20001206-x/grippo | regex/logfmt-general/access@zenodo-20001206-x/regex | 590 | 540 | +9.3 |
| instr_real/regex/logfmt-string/syslog/grippo | regex/logfmt-string/syslog/regex | 590 | 541 | +9.0 |
| instr_real/regex/uuid/syslog@zenodo-20001206-y/grippo | regex/uuid/syslog@zenodo-20001206-y/regex | 751 | 690 | +8.7 |
| instr_real/regex/path/access@zenodo-20001206-x/grippo | regex/path/access@zenodo-20001206-x/regex | 5,292 | 4,870 | +8.7 |
| instr_real/regex/logfmt-general/access@zenodo-18895701/grippo | regex/logfmt-general/access@zenodo-18895701/regex | 670 | 620 | +8.1 |
| instr_time/held_int_auto/grippo-reader_value | held_int_auto/jiff-1.1.1-epoch | 95 | 88 | +8.0 |
| instr_real/regex/date-2/syslog/grippo | regex/date-2/syslog/regex | 849 | 789 | +7.6 |
| instr_time/epoch_uint_s/grippo-reader_value | epoch_uint_s/jiff-1.1.1-epoch | 71 | 66 | +7.6 |
| instr_strmatch/x-empty-captures-count | x-empty-captures-count-regex | 19,653 | 18,299 | +7.4 |
| instr_real/regex/uuid/access@zenodo-20001206-x/grippo | regex/uuid/access@zenodo-20001206-x/regex | 988 | 920 | +7.3 |
| instr_time/held_int/grippo-reader_value | held_int/jiff-1.1.1-epoch | 74 | 69 | +7.2 |
| instr_real/regex/uuid/syslog/grippo | regex/uuid/syslog/regex | 1,051 | 981 | +7.2 |
| instr_real/regex/date-2/syslog@sotm34/grippo | regex/date-2/syslog@sotm34/regex | 895 | 835 | +7.2 |
| instr_strmatch_set/build-agents-5 | build-agents-5-regexset | 1,218,586 | 1,138,435 | +7.0 |
| instr_time/held_float/grippo-reader_value | held_float/jiff-1.1.1-epoch | 97 | 91 | +6.6 |
| instr_real/regex/logfmt-general/access/grippo | regex/logfmt-general/access/regex | 819 | 769 | +6.5 |
| instr_time/epoch_int/grippo-parse_value | epoch_int/jiff-1.1.1-epoch | 70 | 66 | +6.1 |
| instr_real/regex/logfmt-general/access@zenodo-20001206-y/grippo | regex/logfmt-general/access@zenodo-20001206-y/regex | 894 | 844 | +5.9 |
| instr_time/epoch_int_auto/grippo-reader_value | epoch_int_auto/jiff-1.1.1-epoch | 90 | 85 | +5.9 |
| instr_time/held_int/grippo-parse_value | held_int/jiff-1.1.1-epoch | 73 | 69 | +5.8 |
| instr_real/regex/time/access@sotm34/grippo | regex/time/access@sotm34/regex | 1,462 | 1,382 | +5.8 |
| instr_real/regex/uuid/access/grippo | regex/uuid/access/regex | 1,378 | 1,303 | +5.8 |
| instr_real/regex/time/access@zenodo-18895701/grippo | regex/time/access@zenodo-18895701/regex | 1,564 | 1,479 | +5.7 |
| instr_real/regex/time/access@zenodo-20001206-y/grippo | regex/time/access@zenodo-20001206-y/regex | 1,534 | 1,451 | +5.7 |
| instr_real/regex/time/access/grippo | regex/time/access/regex | 1,551 | 1,468 | +5.6 |
| instr_real/regex/time/access@zenodo-20001206-x/grippo | regex/time/access@zenodo-20001206-x/regex | 1,677 | 1,591 | +5.4 |
| instr_real/regex/logfmt-general/access@sotm34/grippo | regex/logfmt-general/access@sotm34/regex | 985 | 936 | +5.3 |
| instr_real/regex/logfmt-string/syslog@zenodo-20001206-y/grippo | regex/logfmt-string/syslog@zenodo-20001206-y/regex | 908 | 862 | +5.3 |
| instr_time/epoch_int_ms/grippo-parse_value | epoch_int_ms/jiff-1.1.1-epoch | 83 | 79 | +5.1 |
| instr_strmatch_set/build-agents-2 | build-agents-2-regexset | 893,255 | 850,613 | +5.0 |
| instr_time/epoch_int_us/grippo-parse_value | epoch_int_us/jiff-1.1.1-epoch | 85 | 81 | +4.9 |
| instr_time/held_int_ms/grippo-parse_value | held_int_ms/jiff-1.1.1-epoch | 86 | 82 | +4.9 |
| instr_time/held_mixed/grippo-parse_value | held_mixed/jiff-1.1.1-epoch | 87 | 83 | +4.8 |
| instr_time/held_int_us/grippo-parse_value | held_int_us/jiff-1.1.1-epoch | 88 | 84 | +4.8 |
| instr_time/epoch_int_auto/grippo-reader_typed | epoch_int_auto/jiff-1.1.1-epoch | 89 | 85 | +4.7 |
| instr_time/epoch_uint_s/grippo-parse_value | epoch_uint_s/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_time/epoch_int/grippo-reader_value | epoch_int/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_time/epoch_int/grippo-parse_value-abort | epoch_int/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_real/regex/ipv6-address/syslog@zenodo-20001206-x/grippo | regex/ipv6-address/syslog@zenodo-20001206-x/regex | 1,230 | 1,177 | +4.5 |
| instr_real/regex/url/syslog@zenodo-20001206-x/grippo | regex/url/syslog@zenodo-20001206-x/regex | 1,231 | 1,178 | +4.5 |
| instr_real/regex/date-1/syslog@zenodo-20001206-x/grippo | regex/date-1/syslog@zenodo-20001206-x/regex | 1,230 | 1,177 | +4.5 |
| instr_real/regex/logfmt-general/syslog@zenodo-20001206-x/grippo | regex/logfmt-general/syslog@zenodo-20001206-x/regex | 795 | 761 | +4.4 |
| instr_real/regex/ipv6-address/syslog/grippo | regex/ipv6-address/syslog/regex | 1,297 | 1,244 | +4.3 |
| instr_real/regex/url/syslog/grippo | regex/url/syslog/regex | 1,306 | 1,253 | +4.2 |
| instr_real/regex/uuid/firewall/grippo | regex/uuid/firewall/regex | 1,971 | 1,893 | +4.1 |
| instr_real/regex/time/firewall/grippo | regex/time/firewall/regex | 1,578 | 1,516 | +4.1 |
| instr_real/regex/ipv6-address/syslog@zenodo-20001206-y/grippo | regex/ipv6-address/syslog@zenodo-20001206-y/regex | 1,361 | 1,309 | +4.0 |
| instr_real/regex/url/syslog@zenodo-20001206-y/grippo | regex/url/syslog@zenodo-20001206-y/regex | 1,383 | 1,331 | +4.0 |
| instr_real/regex/duration/syslog@zenodo-20001206-y/grippo | regex/duration/syslog@zenodo-20001206-y/regex | 1,399 | 1,346 | +3.9 |
| instr_real/regex/time/firewall@sotm34/grippo | regex/time/firewall@sotm34/regex | 1,543 | 1,485 | +3.9 |
| instr_time/held_int_ns/grippo-reader_value | held_int_ns/jiff-1.1.1-epoch | 81 | 78 | +3.8 |
| instr_real/regex/time/syslog@sotm34/grippo | regex/time/syslog@sotm34/regex | 1,495 | 1,440 | +3.8 |
| instr_time/epoch_int_ms/grippo-parse_value-abort | epoch_int_ms/jiff-1.1.1-epoch | 82 | 79 | +3.8 |
| instr_real/regex/time/syslog@zenodo-20001206-x/grippo | regex/time/syslog@zenodo-20001206-x/regex | 1,657 | 1,597 | +3.8 |
| instr_time/epoch_int_us/grippo-parse_value-abort | epoch_int_us/jiff-1.1.1-epoch | 84 | 81 | +3.7 |
| instr_time/held_int_ms/grippo-reader_value | held_int_ms/jiff-1.1.1-epoch | 85 | 82 | +3.7 |
| instr_real/regex/date-3/syslog@zenodo-20001206-y/grippo | regex/date-3/syslog@zenodo-20001206-y/regex | 1,355 | 1,307 | +3.6 |
| instr_real/regex/time/syslog/grippo | regex/time/syslog/regex | 1,828 | 1,763 | +3.6 |
| instr_time/held_mixed/grippo-reader_value | held_mixed/jiff-1.1.1-epoch | 86 | 83 | +3.6 |
| instr_real/regex/date-1/syslog@zenodo-20001206-y/grippo | regex/date-1/syslog@zenodo-20001206-y/regex | 1,528 | 1,475 | +3.6 |
| instr_real/regex/time/syslog@secrepo/grippo | regex/time/syslog@secrepo/regex | 2,152 | 2,078 | +3.6 |
| instr_real/regex/time/syslog@zenodo-20001206-y/grippo | regex/time/syslog@zenodo-20001206-y/regex | 1,892 | 1,828 | +3.5 |
| instr_time/epoch_int_auto/grippo-reader_value-abort | epoch_int_auto/jiff-1.1.1-epoch | 88 | 85 | +3.5 |
| instr_real/regex/date-3/firewall/grippo | regex/date-3/firewall/regex | 1,333 | 1,288 | +3.5 |
| instr_real/regex/url/access@sotm34/grippo | regex/url/access@sotm34/regex | 1,549 | 1,498 | +3.4 |
| instr_real/regex/duration/access@zenodo-18895701/grippo | regex/duration/access@zenodo-18895701/regex | 1,608 | 1,555 | +3.4 |
| instr_real/regex/rfc3339/syslog/grippo | regex/rfc3339/syslog/regex | 2,521 | 2,440 | +3.3 |
| instr_real/regex/rfc3339/syslog@zenodo-20001206-y/grippo | regex/rfc3339/syslog@zenodo-20001206-y/regex | 2,490 | 2,410 | +3.3 |
| instr_real/regex/date-1/syslog/grippo | regex/date-1/syslog/regex | 1,660 | 1,608 | +3.3 |
| instr_real/regex/duration/syslog/grippo | regex/duration/syslog/regex | 1,704 | 1,651 | +3.2 |
| instr_real/regex/date-2/access@sotm34/grippo | regex/date-2/access@sotm34/regex | 1,478 | 1,433 | +3.1 |
| instr_real/regex/date-2/access@zenodo-18895701/grippo | regex/date-2/access@zenodo-18895701/regex | 1,504 | 1,459 | +3.1 |
| instr_real/regex/date-2/access@zenodo-20001206-y/grippo | regex/date-2/access@zenodo-20001206-y/regex | 1,504 | 1,459 | +3.1 |
| instr_real/regex/date-2/access/grippo | regex/date-2/access/regex | 1,504 | 1,459 | +3.1 |
| instr_real/regex/date-2/access@zenodo-20001206-x/grippo | regex/date-2/access@zenodo-20001206-x/regex | 1,529 | 1,484 | +3.0 |
| instr_time/epoch_int/grippo-reader_typed | epoch_int/jiff-1.1.1-epoch | 68 | 66 | +3.0 |
| instr_real/regex/date-3/syslog/grippo | regex/date-3/syslog/regex | 1,549 | 1,504 | +3.0 |
| instr_real/regex/duration/access/grippo | regex/duration/access/regex | 1,829 | 1,776 | +3.0 |
| instr_real/regex/date-1/access/grippo | regex/date-1/access/regex | 1,829 | 1,776 | +3.0 |
| instr_json_frame/lf-ndjson-chunk | lf-ndjson-memchr-vec-chunk | 40,214 | 39,077 | +2.9 |
| instr_real/regex/date-3/syslog@secrepo/grippo | regex/date-3/syslog@secrepo/regex | 1,558 | 1,514 | +2.9 |
| instr_real/regex/logfmt-general/syslog/grippo | regex/logfmt-general/syslog/regex | 1,643 | 1,597 | +2.8 |
| instr_real/regex/date-1/access@zenodo-20001206-y/grippo | regex/date-1/access@zenodo-20001206-y/regex | 1,985 | 1,932 | +2.7 |
| instr_real/regex/date-3/firewall@sotm34/grippo | regex/date-3/firewall@sotm34/regex | 1,549 | 1,508 | +2.7 |
| instr_real/regex/date-3/syslog@sotm34/grippo | regex/date-3/syslog@sotm34/regex | 1,698 | 1,656 | +2.6 |
| instr_strmatch/x-pcre-line-end-lazy-for | x-pcre-line-end-lazy-for-regex | 976 | 952 | +2.5 |
| instr_real/regex/date-3/syslog@zenodo-20001206-x/grippo | regex/date-3/syslog@zenodo-20001206-x/regex | 1,839 | 1,795 | +2.5 |
| instr_strmatch_set/find-open-20-hit | find-open-20-hit-joined | 1,573 | 1,536 | +2.4 |
| instr_real/regex/duration/firewall/grippo | regex/duration/firewall/regex | 2,350 | 2,297 | +2.3 |
| instr_real/regex/logfmt-general/syslog@zenodo-20001206-y/grippo | regex/logfmt-general/syslog@zenodo-20001206-y/regex | 2,139 | 2,094 | +2.2 |
| instr_real/regex/uuid/firewall@bots-v1/grippo | regex/uuid/firewall@bots-v1/regex | 3,917 | 3,835 | +2.1 |
| instr_strmatch_set/find-open-5-hit | find-open-5-hit-joined | 1,317 | 1,290 | +2.1 |
| instr_real/regex/date-1/firewall/grippo | regex/date-1/firewall/regex | 2,416 | 2,367 | +2.1 |
| instr_real/regex/time/firewall@bots-v1/grippo | regex/time/firewall@bots-v1/regex | 2,003 | 1,962 | +2.1 |
| instr_strmatch_set/find-open-100-hit | find-open-100-hit-joined | 1,522 | 1,492 | +2.0 |
| instr_real/regex/date-1/syslog@sotm34/grippo | regex/date-1/syslog@sotm34/regex | 2,718 | 2,665 | +2.0 |
| instr_real/regex/ipv4-address/syslog@zenodo-20001206-x/grippo | regex/ipv4-address/syslog@zenodo-20001206-x/regex | 2,745 | 2,692 | +2.0 |
| instr_real/regex/url/access@zenodo-20001206-y/grippo | regex/url/access@zenodo-20001206-y/regex | 2,448 | 2,402 | +1.9 |
| instr_real/regex/logfmt-general/syslog@sotm34/grippo | regex/logfmt-general/syslog@sotm34/regex | 2,611 | 2,562 | +1.9 |
| instr_real/regex/logfmt-string/firewall/grippo | regex/logfmt-string/firewall/regex | 2,203 | 2,163 | +1.8 |
| instr_strmatch/x-empty-captures-fold | x-empty-captures-fold-regex | 64,236 | 63,079 | +1.8 |
| instr_real/regex/url/access/grippo | regex/url/access/regex | 2,526 | 2,480 | +1.8 |
| instr_real/regex/mac-address/syslog/grippo | regex/mac-address/syslog/regex | 1,595 | 1,568 | +1.7 |
| instr_strmatch_set/find-wide-1000-hit | find-wide-1000-hit-joined | 1,273 | 1,251 | +1.7 |
| instr_strmatch_set/find-agents-5-hit | find-agents-5-hit-joined | 1,181 | 1,162 | +1.7 |
| instr_real/regex/duration/syslog@sotm34/grippo | regex/duration/syslog@sotm34/regex | 3,231 | 3,178 | +1.7 |
| instr_real/regex/date-3/firewall@bots-v1/grippo | regex/date-3/firewall@bots-v1/regex | 2,340 | 2,304 | +1.6 |
| instr_real/regex/ipv4-address/syslog@zenodo-20001206-y/grippo | regex/ipv4-address/syslog@zenodo-20001206-y/regex | 3,076 | 3,029 | +1.5 |
| instr_time/epoch_uint_s/grippo-parse_value-abort | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_uint_s/grippo-reader_value-abort | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_uint_s/grippo-reader_typed | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_int/grippo-reader_value-abort | epoch_int/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_strmatch_set/find-agents-20-hit | find-agents-20-hit-joined | 1,305 | 1,286 | +1.5 |
| instr_strmatch/x-empty-count | x-empty-count-regex | 18,438 | 18,171 | +1.5 |
| instr_real/regex/url/access@zenodo-20001206-x/grippo | regex/url/access@zenodo-20001206-x/regex | 2,845 | 2,804 | +1.5 |
| instr_real/regex/ipv4-address/syslog/grippo | regex/ipv4-address/syslog/regex | 3,141 | 3,097 | +1.4 |
| instr_time/epoch_int_ns/grippo-reader_value | epoch_int_ns/jiff-1.1.1-epoch | 76 | 75 | +1.3 |
| instr_real/regex/url/access@zenodo-18895701/grippo | regex/url/access@zenodo-18895701/regex | 3,214 | 3,172 | +1.3 |
| instr_strmatch_set/find-agents-2-hit | find-agents-2-hit-joined | 1,219 | 1,204 | +1.3 |
| instr_time/epoch_int_ms/grippo-reader_value | epoch_int_ms/jiff-1.1.1-epoch | 80 | 79 | +1.3 |
| instr_time/epoch_uint_ms/grippo-parse_value | epoch_uint_ms/jiff-1.1.1-epoch | 80 | 79 | +1.3 |
| instr_real/regex/ipv4-address/syslog@sotm34/grippo | regex/ipv4-address/syslog@sotm34/regex | 3,130 | 3,093 | +1.2 |
| instr_strmatch_set/find-agents-100-hit | find-agents-100-hit-joined | 1,480 | 1,462 | +1.2 |
| instr_real/regex/duration/firewall@bots-v1/grippo | regex/duration/firewall@bots-v1/regex | 4,535 | 4,483 | +1.2 |
| instr_time/epoch_float/grippo-parse_value | epoch_float/jiff-1.1.1-epoch | 89 | 88 | +1.1 |
| instr_time/epoch_float_neg/grippo-parse_value | epoch_float_neg/jiff-1.1.1-epoch | 89 | 88 | +1.1 |
| instr_real/regex/mac-address/syslog@sotm34/grippo | regex/mac-address/syslog@sotm34/regex | 2,405 | 2,379 | +1.1 |
| instr_real/regex/ipv4-address/syslog@secrepo/grippo | regex/ipv4-address/syslog@secrepo/regex | 3,617 | 3,581 | +1.0 |
| instr_real/regex/mac-address/firewall/grippo | regex/mac-address/firewall/regex | 2,320 | 2,298 | +1.0 |
| instr_ini/grippo | configparser | 1,315,910 | 1,305,282 | +0.8 |
| instr_real/regex/date-1/firewall@bots-v1/grippo | regex/date-1/firewall@bots-v1/regex | 4,787 | 4,751 | +0.8 |
| instr_strmatch/cold-pcre-list | cold-pcre-list-regex | 280,393 | 278,475 | +0.7 |
| instr_real/regex/ipv4-address/access@sotm34/grippo | regex/ipv4-address/access@sotm34/regex | 5,811 | 5,776 | +0.6 |
| instr_strmatch/find-iter-set-32-regex-tier | find-iter-set-32-regex-tier-regex | 14,834 | 14,765 | +0.5 |
| instr_real/regex/ipv4-address/access/grippo | regex/ipv4-address/access/regex | 8,166 | 8,129 | +0.5 |
| instr_real/regex/ipv4-address/firewall@bots-v3/grippo | regex/ipv4-address/firewall@bots-v3/regex | 3,799 | 3,782 | +0.4 |
| instr_real/regex/mac-address/firewall@bots-v1/grippo | regex/mac-address/firewall@bots-v1/regex | 4,504 | 4,485 | +0.4 |
| instr_real/regex/ipv4-address/access@zenodo-20001206-y/grippo | regex/ipv4-address/access@zenodo-20001206-y/regex | 9,243 | 9,208 | +0.4 |
| instr_strmatch/captures-regex-tier | captures-regex-tier-regex | 2,376 | 2,368 | +0.3 |
| instr_real/regex/ipv4-address/access@zenodo-20001206-x/grippo | regex/ipv4-address/access@zenodo-20001206-x/regex | 8,315 | 8,288 | +0.3 |
| instr_real/regex/ipv4-address/firewall@sotm34/grippo | regex/ipv4-address/firewall@sotm34/regex | 10,716 | 10,696 | +0.2 |
| instr_real/regex/ipv4-address/firewall/grippo | regex/ipv4-address/firewall/regex | 10,884 | 10,873 | +0.1 |
| instr_real/regex/logfmt-string/firewall@bots-v1/grippo | regex/logfmt-string/firewall@bots-v1/regex | 7,950 | 7,946 | +0.1 |

</details>
