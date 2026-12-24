# 0.5.11 against 0.5.10

**0.5.11 takes fewer instructions than 0.5.10 on 542 of 2,267 bench rows and more on 69. The rest are within 2%. On 91 of the 517 rows that race an alternative, the alternative takes fewer.**

Both releases were built the same way in one directory on one host: release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ, and glibc malloc with `tcache_count=4096`. A figure is `instructions:u` an iteration, counted after a warm-up a fifth as long. 502 rows are new and 25 are gone. The 7 control arms, which no release changes, moved by +0.9% at most (W5).

[Every row](data/release-speed.tsv) has its [tier](strmatch.md#tiers), its allocations and its alternative. [performance.md](performance.md#where-alternatives-win) says where an alternative wins and why.

## Whole workloads

<details>
<summary>Every workload</summary>

| Workload | 0.5.10 [instructions] | 0.5.11 [instructions] | Change [%] |
| --- | ---: | ---: | ---: |
| W1/flat15-count | 64,512 | 39,676 | -38.5 |
| W1/flat15-fields | 86,653 | 62,031 | -28.4 |
| W1/flat15-store | 107,649 | 83,339 | -22.6 |
| W1/flat15-typed | 218,208 | 190,771 | -12.6 |
| W1/flat30-count | 113,718 | 73,653 | -35.2 |
| W1/flat30-fields | 152,627 | 109,165 | -28.5 |
| W1/flat30-store | 184,983 | 143,317 | -22.5 |
| W1/flat30-typed | 395,545 | 344,624 | -12.9 |
| W1/nested15-count | 13,971,934 | 7,815,701 | -44.1 |
| W1/nested15-fields | 20,212,527 | 14,147,278 | -30.0 |
| W1/nested15-store | 24,708,311 | 18,480,596 | -25.2 |
| W1/nested15-typed | 48,718,943 | 42,674,176 | -12.4 |
| W2/all | 234,404,923 | 216,309,777 | -7.7 |
| W2/conditions | 136,450,429 | 124,255,789 | -8.9 |
| W2/convert | 113,428,583 | 107,294,861 | -5.4 |
| W2/date | 114,946,479 | 113,576,957 | -1.2 |
| W2/grok | 86,473,127 | 85,163,748 | -1.5 |
| W2/gsub | 129,119,112 | 124,888,973 | -3.3 |
| W3/frame | 241,500 | 230,696 | -4.5 |
| W3/has | 11,365,149 | 10,104,100 | -11.1 |
| W3/literals | 5,785,740 | 5,953,567 | +2.9 |
| W3/parse | 3,785,700 | 3,821,013 | +0.9 |
| W3/scrub | 84,293,531 | 79,371,023 | -5.8 |
| W3/scrub-coloured | 127,697,308 | 88,846,133 | -30.4 |
| W4/all | 3,688,422,301 | 3,453,075,059 | -6.4 |
| W4/copy | 928,836 | 917,595 | -1.2 |
| W4/filters | 404,748,012 | 389,275,008 | -3.8 |
| W4/mask | 1,523,473,689 | 1,419,548,691 | -6.8 |
| W4/scoped | 1,346,521,230 | 1,199,717,093 | -10.9 |
| W4/scrub | 1,771,729,866 | 1,641,865,334 | -7.3 |
| W5/held-store | 211,041 | 155,209 | -26.5 |
| W5/numbers-count | 79,842 | 44,081 | -44.8 |
| W5/numbers-typed | 262,976 | 229,092 | -12.9 |
| W5/wide-fields | 190,807 | 134,140 | -29.7 |
| W5/wide-json | 32,401 | 32,425 | +0.1 |
| W6/msgpack-fields | 103,565 | 100,541 | -2.9 |
| W6/msgpack-typed | 227,530 | 222,615 | -2.2 |
| W6/otlp-fields | 123,926 | 112,134 | -9.5 |
| W6/otlp-typed | 148,025 | 136,711 | -7.6 |
| W7/big-syslog | 4,389 | 4,384 | -0.1 |
| W7/compile-routing | 9,872,000 | 8,641,704 | -12.5 |
| W7/firstcall-fields | 2,010 | 1,539 | -23.4 |
| W7/firstcall-json | 6,560 | 6,757 | +3.0 |
| W7/firstcall-xml | 3,396 | 3,570 | +5.1 |
| W7/firstloop-fields | 1,852 | 1,374 | -25.8 |
| W7/firstloop-json | 679 | 655 | -3.5 |
| W7/firstloop-xml | 2,860 | 2,852 | -0.3 |
| W7/firstset-fields | 20,062 | 13,138 | -34.5 |
| W7/firstset-json | 7,480 | 7,617 | +1.8 |
| W7/firstset-xml | 28,067,706 | 27,337,428 | -2.6 |
| W7/gzip-ndjson30 | 469,051 | 428,093 | -8.7 |
| W7/numeric12-fields | 134,756 | 127,840 | -5.1 |
| W7/numeric12-json | 161,954 | 159,280 | -1.7 |
| W7/numeric12-xml | 46,771,625 | 44,036,996 | -5.8 |
| W7/rowsfirst-fields | 21,394 | 18,255 | -14.7 |
| W7/rowsfirst-json | 12,918 | 12,739 | -1.4 |
| W7/rowslast-fields | 27,613 | 22,536 | -18.4 |
| W7/rowslast-json | 38,758 | 39,903 | +3.0 |
| W7/sep1-fields | 37,435 | 27,130 | -27.5 |
| W7/sep1-json | 86,812 | 86,257 | -0.6 |
| W7/sep1-xml | 11,736,202 | 11,573,755 | -1.4 |
| W7/sep2-fields | 74,108 | 53,523 | -27.8 |
| W7/sep2-json | 172,862 | 171,797 | -0.6 |
| W7/sep2-xml | 23,296,455 | 22,980,286 | -1.4 |
| W7/sep4-fields | 147,458 | 106,329 | -27.9 |
| W7/sep4-json | 344,962 | 342,877 | -0.6 |
| W7/sep4-xml | 46,392,434 | 45,775,933 | -1.3 |
| W7/sep8-fields | 294,174 | 212,101 | -27.9 |
| W7/sep8-json | 689,162 | 685,037 | -0.6 |
| W7/sep8-xml | 92,640,144 | 91,375,464 | -1.4 |
| W7/short-count | 319,684 | 172,412 | -46.1 |
| W7/short-fields | 423,508 | 274,895 | -35.1 |

</details>

## By bench

<details>
<summary>Every bench, largest first</summary>

| Bench | Rows [n] | Fewer [n] | More [n] | Median change [%] |
| --- | ---: | ---: | ---: | ---: |
| instr_strmatch | 478 | 47 | 12 | -0.0 |
| instr_find_agree | 389 | 34 | 0 | -0.2 |
| instr_paths_small | 279 | 16 | 2 | -0.0 |
| instr_time | 261 | 124 | 11 | -1.4 |
| instr_set | 141 | 55 | 15 | -1.3 |
| vs_crates | 84 | 9 | 0 | -0.0 |
| instr_json_frame | 79 | 14 | 0 | -0.0 |
| instr_grok_list | 75 | 20 | 5 | -0.3 |
| instr_scrub | 66 | 54 | 2 | -18.0 |
| instr_json_write | 42 | 21 | 3 | -1.8 |
| W7 | 33 | 17 | 3 | -2.6 |
| instr_detect | 29 | 11 | 0 | -1.0 |
| instr_digits | 25 | 0 | 0 | -0.0 |
| instr_one | 18 | 4 | 1 | -0.2 |
| instr_xml_repeats | 18 | 12 | 0 | -8.9 |
| instr_xml_fields | 16 | 4 | 0 | +0.0 |
| instr_cel_time | 15 | 5 | 0 | -1.5 |
| instr_line_end_d | 15 | 0 | 4 | +0.0 |
| instr_lines | 14 | 8 | 0 | -45.9 |
| instr_pairs | 14 | 4 | 1 | -0.0 |
| instr_xml_reads | 14 | 3 | 3 | +0.8 |
| W1 | 12 | 12 | 0 | -26.8 |
| instr_int | 12 | 11 | 0 | -5.7 |
| instr_ipset | 12 | 0 | 0 | -0.1 |
| instr_literalset | 12 | 0 | 2 | +0.0 |
| instr_msgpack_frame | 11 | 9 | 0 | -8.7 |
| instr_hostile | 8 | 2 | 0 | +0.0 |
| instr_syslog | 8 | 0 | 0 | -0.2 |
| instr_logfmt | 7 | 5 | 0 | -4.6 |
| W2 | 6 | 4 | 0 | -4.3 |
| W3 | 6 | 4 | 1 | -5.2 |
| W4 | 6 | 5 | 0 | -6.6 |
| instr_fields_json | 6 | 3 | 0 | -9.1 |
| instr_open | 6 | 2 | 1 | -0.6 |
| instr_ua | 6 | 2 | 0 | -0.9 |
| W5 | 5 | 4 | 0 | -26.5 |
| W6 | 4 | 4 | 0 | -5.3 |
| instr_cel_parse | 4 | 0 | 2 | +1.8 |
| instr_msgpack_sniff | 4 | 0 | 0 | +0.0 |
| instr_protobuf | 4 | 3 | 0 | -8.3 |
| instr_tokio | 4 | 2 | 0 | -2.5 |
| instr_cri | 3 | 0 | 0 | +0.0 |
| instr_csv | 3 | 2 | 0 | -32.8 |
| instr_w3c | 3 | 2 | 0 | -21.1 |
| instr_http | 2 | 2 | 0 | -13.4 |
| instr_ini | 2 | 0 | 0 | -0.5 |
| instr_msgpack | 2 | 2 | 0 | -11.8 |
| instr_text | 2 | 0 | 1 | +5.2 |
| instr_toml | 2 | 0 | 0 | -1.1 |

</details>

## Rows that take more

<details>
<summary>69 rows, largest first</summary>

| Row | Why | 0.5.10 [instructions] | 0.5.11 [instructions] | Change [%] |
| --- | --- | ---: | ---: | ---: |
| instr_strmatch/probe-kv-nc |  | 6,999 | 10,133 | +44.8 |
| instr_strmatch/probe-kv-m-nc |  | 6,999 | 10,133 | +44.8 |
| instr_strmatch/probe-kv-meta-none-find |  | 116 | 134 | +15.5 |
| instr_set/eq1/hand/miss |  | 952 | 1,049 | +10.2 |
| instr_text/domain-split | the splitter is unchanged and the arm now checks its answers before it counts, where the 0.5.10 arm on this code still reads 464 | 465 | 511 | +10.0 |
| instr_set/turn/miss |  | 986,124 | 1,072,861 | +8.8 |
| instr_strmatch/x-empty-captures-count | a pattern that can match empty turns off a regex engine rule that lost matches before a byte that is not UTF-8, and its count now tests each search for a start inside a character | 18,237 | 19,781 | +8.5 |
| instr_set/eq1/hand/swapped_last |  | 1,365 | 1,462 | +7.1 |
| instr_set/turn/swapped_last |  | 1,237,543 | 1,323,196 | +6.9 |
| instr_grok_list/cold-foreign-combinedapache-regex-first |  | 8,987,670 | 9,511,669 | +5.8 |
| instr_strmatch/x-empty-count | a pattern that can match empty turns off a regex engine rule that lost matches before a byte that is not UTF-8, and its count now tests each search for a start inside a character | 17,549 | 18,487 | +5.3 |
| instr_line_end_d/d47-java | `find` and `find_iter` share one search of a line, and a line of a few bytes takes about 32 instructions more to reach it | 16,275 | 17,143 | +5.3 |
| instr_line_end_d/d47-pcre | `find` and `find_iter` share one search of a line, and a line of a few bytes takes about 32 instructions more to reach it | 16,275 | 17,143 | +5.3 |
| instr_strmatch/x-once-start-for-regex |  | 530 | 558 | +5.3 |
| instr_strmatch/x-start-class-find-regex |  | 342 | 360 | +5.3 |
| instr_set/hand/swapped_miss |  | 2,301 | 2,422 | +5.3 |
| instr_literalset/new/few_boundary | the matches come as the text is read, holding only those a longer literal could still beat, where 0.5.10 read and sorted every candidate in the text before the first | 2,363 | 2,485 | +5.2 |
| instr_strmatch/x-start-run-find-regex |  | 273 | 287 | +5.1 |
| W7/firstcall-xml | a read below a place first checks that the place is an element of this record | 3,396 | 3,570 | +5.1 |
| instr_line_end_d/d27-pcre | `find` and `find_iter` share one search of a line, and a line of a few bytes takes about 32 instructions more to reach it | 16,969 | 17,833 | +5.1 |
| instr_strmatch/x-start-digits-find-regex |  | 348 | 365 | +4.9 |
| instr_set/hand/swapped_last |  | 2,451 | 2,569 | +4.8 |
| instr_set/hand/miss |  | 2,741 | 2,870 | +4.7 |
| instr_grok_list/cisco_fw_106023-late_miss |  | 202 | 211 | +4.5 |
| instr_open/xml-walk | each open element holds the keyed rule its parents match, so a walk with keyed rules reads no parent's name twice | 58,680 | 61,217 | +4.3 |
| instr_strmatch/x-java-empty-for | a pattern that can match empty turns off a regex engine rule that lost matches before a byte that is not UTF-8, and each search now steps past the rest of a character itself | 25,623 | 26,724 | +4.3 |
| instr_set/many/swapped_last |  | 3,098 | 3,222 | +4.0 |
| instr_json_write/json-small-serde |  | 6,003 | 6,242 | +4.0 |
| instr_cel_parse/grippo |  | 105,612,061 | 109,751,306 | +3.9 |
| instr_xml_reads/batch2 |  | 17,696 | 18,375 | +3.8 |
| instr_line_end_d/d27-java |  | 18,517 | 19,187 | +3.6 |
| instr_cel_parse/refuse |  | 9,580,210 | 9,925,837 | +3.6 |
| instr_paths_small/json-deep-nest-sonic |  | 1,261 | 1,305 | +3.5 |
| instr_one/wrong/cel |  | 3,913 | 4,048 | +3.4 |
| instr_time/epoch_int_auto/chrono-0.4.46-from_timestamp |  | 204 | 211 | +3.4 |
| instr_strmatch/x-empty-for | a pattern that can match empty turns off a regex engine rule that lost matches before a byte that is not UTF-8, and each search now steps past the rest of a character itself | 26,903 | 27,822 | +3.4 |
| instr_literalset/new/few |  | 577 | 596 | +3.3 |
| instr_paths_small/json-mid-first4-keys |  | 3,270 | 3,373 | +3.2 |
| instr_xml_reads/batch3 |  | 21,240 | 21,908 | +3.1 |
| W7/firstcall-json |  | 6,560 | 6,757 | +3.0 |
| W7/rowslast-json |  | 38,758 | 39,903 | +3.0 |
| instr_strmatch/x-byte-for-long |  | 2,565 | 2,640 | +2.9 |
| W3/literals |  | 5,785,740 | 5,953,567 | +2.9 |
| instr_set/turn/swapped_miss |  | 1,163,652 | 1,197,317 | +2.9 |
| instr_time/epoch_text_auto/jiff-1.1.1-epoch |  | 244 | 251 | +2.9 |
| instr_pairs/sd |  | 1,244 | 1,276 | +2.6 |
| instr_time/held_mixed/chrono-0.4.46-from_timestamp |  | 195 | 200 | +2.6 |
| instr_json_write/xml-events-sonic |  | 20,707 | 21,233 | +2.5 |
| instr_set/cold-set-986-hand-text-first |  | 1,189,420 | 1,218,391 | +2.4 |
| instr_time/held_int_ns/time-0.3.55-epoch |  | 207 | 212 | +2.4 |
| instr_grok_list/cold-foreign-combinedapache |  | 13,691,277 | 14,017,100 | +2.4 |
| instr_set/cold-set-986-hand-text |  | 1,187,470 | 1,215,180 | +2.3 |
| instr_grok_list/cold-foreign-httpderrorlog |  | 23,305,148 | 23,843,003 | +2.3 |
| instr_time/epoch_int_auto/time-0.3.55-epoch |  | 265 | 271 | +2.3 |
| instr_json_write/xml-events-serde |  | 28,356 | 28,991 | +2.2 |
| instr_xml_reads/alone5 |  | 64,408 | 65,819 | +2.2 |
| instr_grok_list/grippo-miss |  | 577 | 590 | +2.2 |
| instr_set/many/swapped_miss |  | 2,990 | 3,055 | +2.2 |
| instr_time/epoch_text_auto/time-0.3.55-epoch |  | 419 | 428 | +2.1 |
| instr_time/epoch_int_ns/chrono-0.4.46-from_timestamp |  | 187 | 191 | +2.1 |
| instr_time/epoch_int_us/chrono-0.4.46-from_timestamp |  | 189 | 193 | +2.1 |
| instr_scrub/fields-clean |  | 37,287 | 38,072 | +2.1 |
| instr_time/held_int/time-0.3.55-epoch |  | 192 | 196 | +2.1 |
| instr_set/eq1/cel/miss |  | 7,805 | 7,967 | +2.1 |
| instr_time/epoch_uint_ms/chrono-0.4.46-from_timestamp |  | 193 | 197 | +2.1 |
| instr_time/epoch_int_ms/chrono-0.4.46-from_timestamp |  | 193 | 197 | +2.1 |
| instr_scrub/json1k-clean |  | 113,634 | 115,959 | +2.0 |
| instr_set/first5/third |  | 2,501 | 2,552 | +2.0 |
| instr_set/eq1/cel/swapped_last |  | 8,236 | 8,403 | +2.0 |

</details>

## Rows an alternative wins

<details>
<summary>91 rows, largest first</summary>

| Row | Alternative | grippo [instructions] | It takes [instructions] | Over [%] |
| --- | --- | ---: | ---: | ---: |
| instr_grok_list/cold-foreign-syslogline-first | cold-foreign-syslogline-regex-first | 20,242,432 | 4,360,346 | +364.2 |
| instr_grok_list/cold-foreign-syslogline | cold-foreign-syslogline-regex | 14,494,673 | 4,363,224 | +232.2 |
| instr_grok_list/cold-foreign-combinedapache-anchored-first | cold-foreign-combinedapache-anchored-regex-first | 20,869,402 | 6,791,551 | +207.3 |
| instr_grok_list/cold-foreign-httpderrorlog-anchored-first | cold-foreign-httpderrorlog-anchored-regex-first | 35,453,936 | 14,126,234 | +151.0 |
| instr_grok_list/cold-foreign-combinedapache-anchored | cold-foreign-combinedapache-anchored-regex | 16,825,985 | 6,779,868 | +148.2 |
| instr_grok_list/cold-foreign-httpderrorlog-anchored | cold-foreign-httpderrorlog-anchored-regex | 32,657,466 | 13,831,836 | +136.1 |
| instr_strmatch_set/build-wide-1000 | build-wide-1000-each | 52,382,648 | 26,724,570 | +96.0 |
| instr_grok_list/cold-foreign-combinedapache-first | cold-foreign-combinedapache-regex-first | 18,256,648 | 9,511,669 | +91.9 |
| instr_grok_list/cold-foreign-httpderrorlog-first | cold-foreign-httpderrorlog-regex-first | 26,685,947 | 14,333,440 | +86.2 |
| instr_grok_list/cold-list-first | cold-list-regex-first | 21,319,749 | 12,341,821 | +72.7 |
| instr_grok_list/cold-foreign-httpderrorlog | cold-foreign-httpderrorlog-regex | 23,843,003 | 14,039,454 | +69.8 |
| instr_grok_list/cold-list | cold-list-regex | 19,353,687 | 11,909,731 | +62.5 |
| instr_strmatch_set/find-iter-agents-2-hit | find-iter-agents-2-hit-each | 1,947 | 1,208 | +61.2 |
| instr_grok_list/cold-foreign-combinedapache | cold-foreign-combinedapache-regex | 14,017,100 | 8,871,905 | +58.0 |
| instr_msgpack_frame/split-each-reuse | marker | 412 | 281 | +46.6 |
| instr_json_frame/counted-each-reuse | counted-hand-checked | 151 | 110 | +38.2 |
| instr_strmatch_set/build-agents-100 | build-agents-100-joined | 16,603,590 | 12,182,814 | +36.3 |
| instr_json_frame/lf-each-reuse | lf-memchr | 185 | 136 | +35.8 |
| instr_json_frame/lf-ndjson-each-reuse | lf-ndjson-memchr | 468 | 345 | +35.7 |
| instr_strmatch_set/find-iter-open-5-hit | find-iter-open-5-hit-each | 4,278 | 3,276 | +30.6 |
| instr_set/first/hit_first | short/hit_first | 1,595 | 1,223 | +30.4 |
| instr_json_frame/nul-each-reuse | nul-memchr | 178 | 137 | +29.5 |
| instr_grok_list/cold-5424-stray | cold-5424-stray-regex | 6,767,570 | 5,398,630 | +25.4 |
| instr_grok_list/cold-5424-stray-first | cold-5424-stray-regex-first | 6,762,733 | 5,417,844 | +24.8 |
| instr_strmatch_set/build-open-20 | build-open-20-joined | 13,519,004 | 10,832,210 | +24.8 |
| instr_strmatch_set/build-open-5 | build-open-5-joined | 11,879,942 | 9,554,254 | +24.3 |
| instr_strmatch_set/build-open-100 | build-open-100-joined | 46,369,966 | 37,302,775 | +24.3 |
| instr_time/epoch_int_auto/grippo-parse_value-abort | epoch_int_auto/jiff-1.1.1-epoch | 103 | 85 | +21.2 |
| instr_time/epoch_int_auto/grippo-parse_value | epoch_int_auto/jiff-1.1.1-epoch | 101 | 85 | +18.8 |
| instr_time/held_int_auto/grippo-parse_value | held_int_auto/jiff-1.1.1-epoch | 104 | 88 | +18.2 |
| instr_strmatch_set/find-iter-agents-5-hit | find-iter-agents-5-hit-each | 2,571 | 2,178 | +18.0 |
| instr_set/first/ecs_fault | many/ecs_fault | 30,936 | 26,512 | +16.7 |
| instr_set/set/ecs_fault | many/ecs_fault | 30,915 | 26,512 | +16.6 |
| instr_time/held_int_ns/grippo-parse_value | held_int_ns/jiff-1.1.1-epoch | 90 | 78 | +15.4 |
| instr_time/epoch_int_ns/grippo-parse_value | epoch_int_ns/jiff-1.1.1-epoch | 86 | 75 | +14.7 |
| instr_strmatch_set/build-agents-20 | build-agents-20-each | 1,734,063 | 1,523,683 | +13.8 |
| instr_time/epoch_int_ns/grippo-parse_value-abort | epoch_int_ns/jiff-1.1.1-epoch | 85 | 75 | +13.3 |
| instr_time/held_float/grippo-parse_value | held_float/jiff-1.1.1-epoch | 100 | 91 | +9.9 |
| instr_strmatch/x-empty-captures-count | x-empty-captures-count-regex | 19,781 | 18,299 | +8.1 |
| instr_time/held_int_auto/grippo-reader_value | held_int_auto/jiff-1.1.1-epoch | 95 | 88 | +8.0 |
| instr_time/epoch_uint_s/grippo-reader_value | epoch_uint_s/jiff-1.1.1-epoch | 71 | 66 | +7.6 |
| instr_time/held_int/grippo-reader_value | held_int/jiff-1.1.1-epoch | 74 | 69 | +7.2 |
| instr_strmatch_set/build-agents-5 | build-agents-5-regexset | 1,218,302 | 1,137,214 | +7.1 |
| instr_time/held_float/grippo-reader_value | held_float/jiff-1.1.1-epoch | 97 | 91 | +6.6 |
| instr_time/epoch_int/grippo-parse_value | epoch_int/jiff-1.1.1-epoch | 70 | 66 | +6.1 |
| instr_time/epoch_int_auto/grippo-reader_value | epoch_int_auto/jiff-1.1.1-epoch | 90 | 85 | +5.9 |
| instr_time/held_int/grippo-parse_value | held_int/jiff-1.1.1-epoch | 73 | 69 | +5.8 |
| instr_time/epoch_int_ms/grippo-parse_value | epoch_int_ms/jiff-1.1.1-epoch | 83 | 79 | +5.1 |
| instr_strmatch_set/build-agents-2 | build-agents-2-regexset | 892,906 | 850,207 | +5.0 |
| instr_time/epoch_int_us/grippo-parse_value | epoch_int_us/jiff-1.1.1-epoch | 85 | 81 | +4.9 |
| instr_time/held_int_ms/grippo-parse_value | held_int_ms/jiff-1.1.1-epoch | 86 | 82 | +4.9 |
| instr_time/held_mixed/grippo-parse_value | held_mixed/jiff-1.1.1-epoch | 87 | 83 | +4.8 |
| instr_time/held_int_us/grippo-parse_value | held_int_us/jiff-1.1.1-epoch | 88 | 84 | +4.8 |
| instr_time/epoch_int_auto/grippo-reader_typed | epoch_int_auto/jiff-1.1.1-epoch | 89 | 85 | +4.7 |
| instr_time/epoch_uint_s/grippo-parse_value | epoch_uint_s/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_time/epoch_int/grippo-reader_value | epoch_int/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_time/epoch_int/grippo-parse_value-abort | epoch_int/jiff-1.1.1-epoch | 69 | 66 | +4.5 |
| instr_time/held_int_ns/grippo-reader_value | held_int_ns/jiff-1.1.1-epoch | 81 | 78 | +3.8 |
| instr_time/epoch_int_ms/grippo-parse_value-abort | epoch_int_ms/jiff-1.1.1-epoch | 82 | 79 | +3.8 |
| instr_time/epoch_int_us/grippo-parse_value-abort | epoch_int_us/jiff-1.1.1-epoch | 84 | 81 | +3.7 |
| instr_time/held_int_ms/grippo-reader_value | held_int_ms/jiff-1.1.1-epoch | 85 | 82 | +3.7 |
| instr_time/held_mixed/grippo-reader_value | held_mixed/jiff-1.1.1-epoch | 86 | 83 | +3.6 |
| instr_time/epoch_int_auto/grippo-reader_value-abort | epoch_int_auto/jiff-1.1.1-epoch | 88 | 85 | +3.5 |
| instr_time/epoch_int/grippo-reader_typed | epoch_int/jiff-1.1.1-epoch | 68 | 66 | +3.0 |
| instr_strmatch/x-pcre-line-end-lazy-for | x-pcre-line-end-lazy-for-regex | 979 | 952 | +2.8 |
| instr_strmatch_set/find-open-20-hit | find-open-20-hit-joined | 1,579 | 1,536 | +2.8 |
| instr_strmatch_set/find-open-5-hit | find-open-5-hit-joined | 1,323 | 1,290 | +2.6 |
| instr_strmatch_set/find-open-100-hit | find-open-100-hit-joined | 1,528 | 1,492 | +2.4 |
| instr_strmatch_set/find-wide-1000-hit | find-wide-1000-hit-joined | 1,279 | 1,252 | +2.2 |
| instr_strmatch_set/find-agents-5-hit | find-agents-5-hit-joined | 1,187 | 1,162 | +2.2 |
| instr_strmatch_set/find-agents-20-hit | find-agents-20-hit-joined | 1,311 | 1,286 | +2.0 |
| instr_strmatch/x-empty-captures-fold | x-empty-captures-fold-regex | 64,257 | 63,079 | +1.9 |
| instr_strmatch_set/find-agents-2-hit | find-agents-2-hit-joined | 1,225 | 1,204 | +1.8 |
| instr_strmatch/x-empty-count | x-empty-count-regex | 18,487 | 18,171 | +1.7 |
| instr_strmatch_set/find-agents-100-hit | find-agents-100-hit-joined | 1,486 | 1,462 | +1.6 |
| instr_time/epoch_uint_s/grippo-reader_typed | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_uint_s/grippo-parse_value-abort | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_uint_s/grippo-reader_value-abort | epoch_uint_s/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_int/grippo-reader_value-abort | epoch_int/jiff-1.1.1-epoch | 67 | 66 | +1.5 |
| instr_time/epoch_int_ns/grippo-reader_value | epoch_int_ns/jiff-1.1.1-epoch | 76 | 75 | +1.3 |
| instr_time/epoch_int_ms/grippo-reader_value | epoch_int_ms/jiff-1.1.1-epoch | 80 | 79 | +1.3 |
| instr_time/epoch_uint_ms/grippo-parse_value | epoch_uint_ms/jiff-1.1.1-epoch | 80 | 79 | +1.3 |
| instr_time/epoch_float_neg/grippo-parse_value | epoch_float_neg/jiff-1.1.1-epoch | 89 | 88 | +1.1 |
| instr_time/epoch_float/grippo-parse_value | epoch_float/jiff-1.1.1-epoch | 89 | 88 | +1.1 |
| instr_ini/grippo | configparser | 1,312,861 | 1,302,237 | +0.8 |
| instr_strmatch/cold-pcre-list | cold-pcre-list-regex | 280,421 | 278,381 | +0.7 |
| instr_strmatch/find-iter-set-32-regex-tier | find-iter-set-32-regex-tier-regex | 14,849 | 14,765 | +0.6 |
| instr_strmatch/captures-regex-tier | captures-regex-tier-regex | 2,376 | 2,368 | +0.3 |
| instr_time/epoch_float_neg/grippo-reader_value | epoch_float_neg/jiff-1.1.1-epoch | 88 | 88 | +0.0 |
| instr_time/epoch_int_ms/grippo-reader_typed | epoch_int_ms/jiff-1.1.1-epoch | 79 | 79 | +0.0 |
| instr_time/epoch_uint_ms/grippo-reader_value | epoch_uint_ms/jiff-1.1.1-epoch | 79 | 79 | +0.0 |

</details>
