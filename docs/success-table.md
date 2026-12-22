# 0.5.0 against 0.4.0, row by row

Every row of the success table that has a figure on both 0.5.0 (gunrain grind) and 0.4.0. The verdict comes first, then every row by source. [performance.md](performance.md#where-alternatives-win) has where an alternative still wins.

Both trees were built the same way in one directory on the bench host: release profile, fat LTO, `-C target-cpu=x86-64-v3` with PCLMULQDQ, glibc malloc with `tcache_count=4096`, one fast core pinned. A figure is `instructions:u` an iteration, the count at N less the count at a warm N a fifth the size, so a one-time lazy build drops out. The 0.4.0 side is the `v0.4.0` tag with the 0.5.0 bench sources ported onto it. A [tier](strmatch.md#tiers) is the engine a row ran on, where the bench reports one.

Before is 0.4.0 and after is 0.5.0. A row is `faster` or `slower` past 2% and `same` inside it. Rows from the `vs_crates` bench include the alternatives' own arms, and the `W*/control` rows are the harness with no work in it. Where grippo loses to the alternative the verdict names it.

## 0.5.0 against 0.4.0

**0.5.0 takes fewer instructions than 0.4.0 on 809 of 1,782 rows, within 2% of them on 902 and more than 2% more on 71. 52 rows still cost more instructions than the alternative a developer would use.**

The regex arms on this page ran with a full DFA the regex crate leaves off by default. Counted again on its default features (22 Dec 2026, revision a4bcec2e4), eight rows change sides. The count of 52 and the verdicts below are from the first run.

| Row | grippo 0.5.0 | regex, full DFA | regex, default features | grippo against the default |
| --- | --- | --- | --- | --- |
| build-pcre-list | 538,296 | 875,614 | 241,833 | loses by 122.6% |
| cold-pcre-list | 574,646 | 879,497 | 279,560 | loses by 105.6% |
| instr_ua/user_agent | 28,869 | 31,642 | 27,808 | loses by 3.8% |
| find-iter-regex-tier | 23,359 | 23,548 | 22,753 | loses by 2.7% |
| captures-iter-regex-tier | 23,342 | 23,679 | 22,881 | loses by 2.0% |
| x-pcre-line-end-lazy-for | 966 | 1,073 | 952 | loses by 1.4% |
| x-pcre-line-end-list-for | 3,147 | 3,136 | 3,181 | no longer loses |
| is-match | 611 | 610 | 646 | no longer loses |

grippo now builds the comma list in 246K instructions. [Building on demand](benchmarks.md#building-on-demand) has the figure for a build and one line.

406 rows have no 0.4.0 figure (new in 0.5.0, or the 0.4.0 arm can't run) and 115 `instr_time` arms have no 0.5.0 one because their crate versions changed. The d set bench isn't in the 0.5.0 tree so it has no rows. [Slower than 0.4.0](#slower-than-040) lists the 71 rows that cost more.

A row counts as faster or slower when its instruction count moves past 2% between 0.4.0 and 0.5.0. The median is the middle row's change, and a negative figure is fewer instructions.

<details>
<summary>All 36 sources, largest first</summary>

| Source | Rows | Faster | Within 2% | Slower | Median [%] |
| --- | ---: | ---: | ---: | ---: | ---: |
| All | 1782 | 809 | 902 | 71 | - |
| instr_strmatch | 474 | 140 | 326 | 8 | +0.0 |
| instr_find_agree | 389 | 271 | 118 | 0 | -6.6 |
| instr_paths_small | 209 | 95 | 113 | 1 | -0.1 |
| instr_set | 115 | 53 | 57 | 5 | -1.1 |
| instr_time | 115 | 62 | 52 | 1 | -45.9 |
| vs_crates | 84 | 5 | 66 | 13 | +0.0 |
| instr_json_frame | 58 | 22 | 34 | 2 | -0.0 |
| instr_scrub | 54 | 29 | 8 | 17 | -5.2 |
| W7 | 34 | 19 | 13 | 2 | -2.7 |
| instr_grok_list | 19 | 9 | 6 | 4 | -0.1 |
| instr_detect | 18 | 12 | 4 | 2 | -5.6 |
| instr_cel_time | 15 | 9 | 6 | 0 | -2.6 |
| instr_line_end_d | 15 | 9 | 6 | 0 | -7.8 |
| instr_lines | 14 | 0 | 14 | 0 | -0.6 |
| instr_pairs | 14 | 7 | 7 | 0 | -6.2 |
| instr_xml_fields | 14 | 4 | 8 | 2 | -0.1 |
| instr_xml_reads | 14 | 0 | 14 | 0 | -0.1 |
| instr_xml_repeats | 14 | 7 | 6 | 1 | -10.3 |
| W1 | 13 | 8 | 4 | 1 | -3.3 |
| instr_int | 12 | 12 | 0 | 0 | -9.6 |
| instr_one | 12 | 1 | 11 | 0 | +0.0 |
| instr_hostile | 8 | 4 | 4 | 0 | -1.9 |
| instr_syslog | 8 | 1 | 2 | 5 | +2.0 |
| W2 | 7 | 2 | 4 | 1 | -0.5 |
| W4 | 7 | 4 | 2 | 1 | -3.3 |
| W3 | 6 | 5 | 0 | 1 | -7.3 |
| W5 | 6 | 4 | 1 | 1 | -4.4 |
| instr_open | 6 | 1 | 5 | 0 | -0.2 |
| instr_ua | 6 | 0 | 5 | 1 | +0.3 |
| W6 | 5 | 4 | 0 | 1 | -11.8 |
| instr_cel_parse | 4 | 2 | 1 | 1 | -20.0 |
| instr_tokio | 4 | 4 | 0 | 0 | -6.0 |
| instr_w3c | 3 | 1 | 2 | 0 | +0.0 |
| instr_csv | 2 | 1 | 1 | 0 | -28.0 |
| instr_http | 2 | 2 | 0 | 0 | -13.8 |
| instr_ini | 2 | 0 | 2 | 0 | +0.0 |

</details>

W1 to W7 CPU time is a second pass, pinned after a 45 s warm-up, on the median of each workload's rows without its control. CPU time moves the way instructions do, and the syslog receiver (W3) gains most. Five rows are slower in CPU time by more than 2%: W2/conditions +4.5%, W2/convert +2.3%, W4/copy +3.2%, W7/compile-routing +5.3% and W7/firstcall-fields +9.4%. Only W7/compile-routing (+4.4%) is slower in instructions as well.

| Workload | Rows | Instructions [%] | CPU time [%] | Slower on CPU |
| --- | ---: | ---: | ---: | ---: |
| W3 | 5 | -8.1 | -16.3 | 0 |
| W6 | 4 | -12.6 | -11.2 | 0 |
| W1 | 12 | -3.4 | -6.4 | 0 |
| W5 | 5 | -5.3 | -6.4 | 0 |
| W7 | 33 | -3.1 | -3.8 | 2 |
| W2 | 6 | -0.8 | -3.5 | 2 |
| W4 | 6 | -3.9 | -2.2 | 1 |

## Slower than 0.4.0

71 rows take more than 2% more instructions. 7 are the harness control, 13 are the alternatives' own arms and 51 are grippo's.

| Row | Before | After | Delta | Note |
| --- | ---: | ---: | ---: | --- |
| instr_cel_parse/refuse-span | 15,949,570 | 96,056,288 | +502.2% | |
| instr_json_frame/lf-ndjson-scanner-chunk | 82,576 | 162,195 | +96.4% | |
| instr_json_frame/lf-ndjson-chunk | 99,832 | 149,954 | +50.2% | |
| vs_crates/syslog_anchored.grippo.early_miss | 148.3 | 206.7 | +39.4% | |
| instr_grok_list/cold-5424-regex | 2,124,945 | 2,709,456 | +27.5% | the alternative's own arm |
| instr_grok_list/cold-5424-regex-first | 2,125,159 | 2,708,726 | +27.5% | the alternative's own arm |
| instr_set/first/absent | 753.0 | 897.1 | +19.1% | |
| instr_set/set/absent | 752.0 | 881.1 | +17.2% | |
| instr_scrub/text-url | 40,567 | 45,421 | +12.0% | |
| vs_crates/kv.grippo.late_miss | 381.6 | 415.8 | +9.0% | |
| instr_scrub/cold-scrub-clean-first | 485,966,616 | 527,456,462 | +8.5% | |
| instr_scrub/json1k-clean | 100,282 | 108,656 | +8.4% | |
| instr_scrub/cold-scrub-first | 487,421,810 | 527,445,264 | +8.2% | |
| instr_scrub/cold-scrub | 483,151,825 | 522,281,345 | +8.1% | |
| instr_strmatch/x-byte-count | 275.0 | 297.0 | +8.0% | |
| instr_xml_fields/docs-parse | 420,998 | 453,941 | +7.8% | |
| instr_scrub/cold-scrub-clean | 484,605,347 | 520,922,748 | +7.5% | |
| instr_paths_small/json-small-get1f-walk | 698.1 | 745.8 | +6.8% | |
| instr_scrub/cold-scrub-hand-first | 224,666,754 | 239,634,089 | +6.7% | the alternative's own arm |
| instr_scrub/cold-scrub-hand | 224,786,489 | 239,712,357 | +6.6% | the alternative's own arm |
| instr_detect/xml-auto | 435,720 | 464,323 | +6.6% | |
| instr_detect/xml-named | 434,984 | 463,281 | +6.5% | |
| instr_strmatch/s0-secret-sshd-window | 257.0 | 273.0 | +6.2% | |
| vs_crates/access_anchored.grippo.late_miss | 194.2 | 206.2 | +6.2% | |
| instr_scrub/net-user-regex047-cold | 81,988 | 86,502 | +5.5% | |
| instr_scrub/net-user-none-cold | 63,312 | 66,499 | +5.0% | |
| instr_strmatch/s0-password-sshd-window | 418.0 | 439.0 | +5.0% | |
| instr_scrub/net-user-regexmain-cold | 83,341 | 87,510 | +5.0% | |
| vs_crates/access.grippo.early_miss | 284.6 | 298.6 | +4.9% | |
| W7/compile-routing | 17,599,399 | 18,370,742 | +4.4% | |
| instr_grok_list/each | 2,096 | 2,187 | +4.3% | |
| vs_crates/firewall.grippo.hit | 9,399 | 9,799 | +4.3% | |
| instr_time/invalid_syslog/hand | 26,669 | 27,671 | +3.8% | the alternative's own arm |
| W1/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W2/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W3/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W4/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W5/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W6/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| W7/control | 654.0 | 677.0 | +3.5% | harness control, no work in it |
| instr_scrub/json200-clean | 24,630 | 25,486 | +3.5% | |
| instr_scrub/fields-clone | 663.0 | 686.0 | +3.5% | |
| instr_scrub/text-url-password | 41,081 | 42,467 | +3.4% | |
| instr_xml_fields/events-parse | 72,683 | 75,121 | +3.4% | |
| instr_scrub/net-user-regex047-warm | 45,415 | 46,887 | +3.2% | |
| instr_xml_repeats/events-parse | 71,311 | 73,595 | +3.2% | |
| instr_strmatch/s0-password-long-window | 502.0 | 518.0 | +3.2% | |
| instr_strmatch/s0-secret-long-window | 502.0 | 518.0 | +3.2% | |
| vs_crates/access.grippo.late_miss | 884.7 | 912.1 | +3.1% | |
| instr_scrub/net-user-regexmain-warm | 46,529 | 47,954 | +3.1% | |
| instr_ua/grippo/device | 47,984 | 49,358 | +2.9% | |
| vs_crates/kv.grok_crate.late_miss | 6,914 | 7,105 | +2.8% | the alternative's own arm |
| instr_set/first/ecs_fault | 30,532 | 31,317 | +2.6% | |
| instr_scrub/text-many-tokens | 646,445 | 663,012 | +2.6% | |
| instr_set/set/ecs_fault | 30,525 | 31,300 | +2.5% | |
| instr_strmatch/s0-password-short-window | 238.0 | 244.0 | +2.5% | |
| instr_strmatch/s0-secret-short-window | 238.0 | 244.0 | +2.5% | |
| vs_crates/access_anchored.regex_reuse.hit | 22,149 | 22,703 | +2.5% | the alternative's own arm |
| vs_crates/access_anchored.regex.hit | 22,335 | 22,888 | +2.5% | the alternative's own arm |
| instr_syslog/nopri-lines | 2,329 | 2,385 | +2.4% | |
| vs_crates/access.grippo.hit | 9,496 | 9,720 | +2.4% | |
| vs_crates/access.regex_reuse.hit | 27,600 | 28,248 | +2.3% | the alternative's own arm |
| vs_crates/access.regex.hit | 27,772 | 28,420 | +2.3% | the alternative's own arm |
| instr_set/hand/swapped_miss | 2,222 | 2,271 | +2.2% | the alternative's own arm |
| vs_crates/kv.grok_crate.hit | 10,902 | 11,140 | +2.2% | the alternative's own arm |
| instr_syslog/shaped-no-evidence | 3,356 | 3,426 | +2.1% | |
| instr_strmatch/x-once-start-for | 479.0 | 489.0 | +2.1% | |
| instr_syslog/no-timestamp | 3,328 | 3,397 | +2.1% | |
| instr_syslog/plain-through-nopri | 3,548 | 3,621 | +2.1% | |
| instr_syslog/plain3164 | 3,631 | 3,705 | +2.0% | |
| instr_grok_list/regex-5424-sd | 17,388 | 17,742 | +2.0% | the alternative's own arm |

- The `instr_scrub` rows move with their hand-written arms (cold-scrub-hand +6.6%, cold-scrub +8.1%). The committed corpus differs between the two trees, so those rows move with the data as well as the code.
- `instr_cel_parse/refuse-span` reads each refusal's span, which runs cel's parser for the diagnostic. It went from 15.9M to 96.1M instructions. The compile arms on that example fell (`grippo` 583.2M to 105.2M).
- The two `instr_json_frame` `lf-ndjson` chunk rows and `vs_crates/syslog_anchored.grippo.early_miss` (148 to 207 instructions where the regex crate takes 335) are the largest moves in grippo's own rows after the span row.
- `instr_cel_parse/grippo` and `instr_grok_list/grippo` are listed against arms that aren't alternatives (`refuse-span`, and the `other` case of a grok list), so they're left out of the 52 rows that lose to the alternative.
- logfmt has no 0.5.0 rows. `instr_logfmt` fails its own setup check at this revision, because the pairs, query and prometheus counts it holds moved.

## W1

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| flat15-count | - | 13,720 | 12,835 | -6.4% | faster |
| flat15-fields | - | 18,196 | 17,382 | -4.5% | faster |
| flat15-store | - | 22,345 | 21,551 | -3.6% | faster |
| flat15-typed | - | 44,662 | 43,820 | -1.9% | same |
| flat30-count | - | 46,796 | 45,235 | -3.3% | faster |
| flat30-fields | - | 57,370 | 56,213 | -2.0% | faster |
| flat30-store | - | 65,938 | 64,622 | -2.0% | same |
| flat30-typed | - | 137,106 | 137,415 | +0.2% | same |
| nested15-count | - | 15,948 | 15,006 | -5.9% | faster |
| nested15-fields | - | 23,150 | 21,690 | -6.3% | faster |
| nested15-store | - | 27,872 | 26,476 | -5.0% | faster |
| nested15-typed | - | 53,192 | 52,279 | -1.7% | same |

## W2

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| all | - | 13,289 | 11,731 | -11.7% | faster |
| conditions | - | 6,890 | 6,858 | -0.5% | same |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| convert | - | 5,682 | 5,702 | +0.4% | same |
| date | - | 7,308 | 5,786 | -20.8% | faster |
| grok | - | 4,384 | 4,367 | -0.4% | same |
| gsub | - | 6,559 | 6,489 | -1.1% | same |

## W3

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| frame | - | 569.0 | 262.3 | -53.9% | faster |
| has | - | 12,480 | 11,828 | -5.2% | faster |
| literals | - | 7,451 | 6,851 | -8.1% | faster |
| parse | - | 4,087 | 3,478 | -14.9% | faster |
| scrub | - | 80,222 | 74,989 | -6.5% | faster |

## W4

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| all | - | 947,722 | 905,761 | -4.4% | faster |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| copy | - | 280.6 | 275.6 | -1.8% | same |
| filters | - | 100,860 | 100,789 | -0.1% | same |
| mask | - | 398,587 | 371,534 | -6.8% | faster |
| scoped | - | 360,249 | 334,259 | -7.2% | faster |
| scrub | - | 450,936 | 435,931 | -3.3% | faster |

## W5

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| held-store | - | 227,344 | 211,036 | -7.2% | faster |
| numbers-count | - | 5,321 | 5,039 | -5.3% | faster |
| numbers-typed | - | 17,098 | 16,499 | -3.5% | faster |
| wide-fields | - | 207,357 | 190,933 | -7.9% | faster |
| wide-json | - | 32,368 | 32,371 | +0.0% | same |

## W6

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| msgpack-fields | - | 23,899 | 21,087 | -11.8% | faster |
| msgpack-typed | - | 48,576 | 45,462 | -6.4% | faster |
| otlp-fields | - | 71,546 | 61,912 | -13.5% | faster |
| otlp-typed | - | 86,231 | 74,088 | -14.1% | faster |

## W7

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| big-syslog | - | 4,295 | 4,378 | +1.9% | same |
| compile-routing | - | 17,599,399 | 18,370,742 | +4.4% | slower |
| control | - | 654.0 | 677.0 | +3.5% | slower |
| firstcall-fields | - | 2,052 | 2,014 | -1.8% | same |
| firstcall-json | - | 6,945 | 6,562 | -5.5% | faster |
| firstcall-xml | - | 3,387 | 3,401 | +0.4% | same |
| firstloop-fields | - | 1,895 | 1,870 | -1.3% | same |
| firstloop-json | - | 823.0 | 675.0 | -18.0% | faster |
| firstloop-xml | - | 2,892 | 2,875 | -0.6% | same |
| firstset-fields | - | 20,412 | 20,070 | -1.7% | same |
| firstset-json | - | 7,878 | 7,480 | -5.0% | faster |
| firstset-xml | - | 133,048 | 133,066 | +0.0% | same |
| gzip-ndjson30 | - | 218,200 | 217,102 | -0.5% | same |
| numeric12-fields | - | 8,540 | 8,139 | -4.7% | faster |
| numeric12-json | - | 6,411 | 6,019 | -6.1% | faster |
| numeric12-xml | - | 11,003 | 11,200 | +1.8% | same |
| rowsfirst-fields | - | 5,521 | 5,395 | -2.3% | faster |
| rowsfirst-json | - | 3,770 | 3,263 | -13.5% | faster |
| rowslast-fields | - | 7,104 | 6,947 | -2.2% | faster |
| rowslast-json | - | 12,417 | 9,717 | -21.7% | faster |
| sep1-fields | - | 2,315 | 2,244 | -3.1% | faster |
| sep1-json | - | 1,551 | 1,384 | -10.8% | faster |
| sep1-xml | - | 2,954 | 2,944 | -0.3% | same |
| sep2-fields | - | 4,554 | 4,411 | -3.1% | faster |
| sep2-json | - | 3,026 | 2,691 | -11.1% | faster |
| sep2-xml | - | 5,831 | 5,810 | -0.4% | same |
| sep4-fields | - | 9,032 | 8,744 | -3.2% | faster |
| sep4-json | - | 5,976 | 5,305 | -11.2% | faster |
| sep4-xml | - | 11,588 | 11,544 | -0.4% | same |
| sep8-fields | - | 17,988 | 17,413 | -3.2% | faster |
| sep8-json | - | 11,876 | 10,533 | -11.3% | faster |
| sep8-xml | - | 23,111 | 23,013 | -0.4% | same |
| short-count | - | 5,570 | 5,292 | -5.0% | faster |
| short-fields | - | 7,228 | 6,990 | -3.3% | faster |

## instr_cel_parse

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cel | - | 487,979,632 | 488,090,348 | +0.0% | same |
| grippo | - | 583,151,297 | 105,227,037 | -82.0% | faster, loses to refuse-span by 9.6% |
| refuse | - | 15,962,640 | 9,588,833 | -39.9% | faster |
| refuse-span | - | 15,949,570 | 96,056,288 | +502.2% | slower |

## instr_cel_time

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cel_arith | - | 3,808 | 3,753 | -1.4% | same |
| cel_exists | - | 12,086 | 11,676 | -3.4% | faster |
| dur_compare | - | 7,474 | 7,464 | -0.1% | same |
| dur_hours | - | 3,632 | 3,628 | -0.1% | same |
| low_and | - | 2,623 | 2,288 | -12.8% | faster |
| low_eq | - | 850.0 | 725.0 | -14.7% | faster |
| ts_compare | - | 6,431 | 6,274 | -2.4% | faster |
| ts_day_of_week | - | 5,356 | 5,197 | -3.0% | faster |
| ts_hours_fixed | - | 5,758 | 5,602 | -2.7% | faster |
| ts_hours_named | - | 5,996 | 5,842 | -2.6% | faster |
| ts_int | - | 6,120 | 5,956 | -2.7% | faster |
| ts_minus_ts | - | 8,921 | 8,769 | -1.7% | same |
| ts_plus_duration | - | 9,815 | 9,686 | -1.3% | same |
| ts_string | - | 8,512 | 8,418 | -1.1% | same |
| ts_year | - | 5,480 | 5,325 | -2.8% | faster |

## instr_csv

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| csv | - | 6,056,073 | 6,056,073 | +0.0% | same |
| grippo | - | 2,619,896 | 1,153,007 | -56.0% | faster |

## instr_detect

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cef-auto | - | 14,551 | 11,467 | -21.2% | faster |
| cef-named | - | 14,344 | 11,098 | -22.6% | faster |
| cef-parser | - | 8,889 | 5,618 | -36.8% | faster |
| cef-split | - | 8,440 | 8,438 | -0.0% | same |
| json-miss-gelf | - | 3,073 | 3,095 | +0.7% | same |
| leef-auto | - | 10,491 | 6,974 | -33.5% | faster |
| leef-named | - | 10,197 | 6,620 | -35.1% | faster |
| leef-parser | - | 6,425 | 2,764 | -57.0% | faster |
| leef-split | - | 3,737 | 3,737 | +0.0% | same |
| miss | - | 560.8 | 568.9 | +1.4% | same |
| ndjson-auto | - | 33,718 | 32,412 | -3.9% | faster |
| ndjson-named | - | 32,467 | 31,037 | -4.4% | faster |
| off | - | 4,122 | 3,832 | -7.0% | faster |
| on | - | 4,214 | 3,931 | -6.7% | faster |
| syslog-auto | - | 4,565 | 4,456 | -2.4% | faster |
| syslog-named | - | 4,302 | 3,992 | -7.2% | faster |
| xml-auto | - | 435,720 | 464,323 | +6.6% | slower |
| xml-named | - | 434,984 | 463,281 | +6.5% | slower |

## instr_find_agree

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| 0b-alone3 | - | 7,215 | 7,046 | -2.3% | faster |
| 0b-alone5 | - | 11,668 | 11,456 | -1.8% | same |
| 0b-alone8 | - | 18,891 | 18,631 | -1.4% | same |
| 0b-batch3 | - | 4,345 | 3,655 | -15.9% | faster |
| 0b-batch5 | - | 5,362 | 4,124 | -23.1% | faster |
| 0b-batch8 | - | 6,657 | 4,613 | -30.7% | faster |
| 1024b-alone3 | - | 24,539 | 24,364 | -0.7% | same |
| 1024b-alone5 | - | 39,147 | 38,939 | -0.5% | same |
| 1024b-alone8 | - | 62,803 | 62,545 | -0.4% | same |
| 1024b-batch3 | - | 17,434 | 15,997 | -8.2% | faster |
| 1024b-batch5 | - | 20,759 | 18,233 | -12.2% | faster |
| 1024b-batch8 | - | 72,037 | 21,850 | -69.7% | faster |
| 16384b-alone3 | - | 180,085 | 179,912 | -0.1% | same |
| 16384b-alone5 | - | 340,838 | 340,630 | -0.1% | same |
| 16384b-alone8 | - | 514,928 | 514,666 | -0.1% | same |
| 16384b-batch3 | - | 126,853 | 113,586 | -10.5% | faster |
| 16384b-batch5 | - | 139,633 | 116,212 | -16.8% | faster |
| 16384b-batch8 | - | 155,902 | 119,562 | -23.3% | faster |
| 2048b-alone3 | - | 30,503 | 30,339 | -0.5% | same |
| 2048b-alone5 | - | 49,623 | 49,425 | -0.4% | same |
| 2048b-alone8 | - | 82,232 | 81,989 | -0.3% | same |
| 2048b-batch3 | - | 22,484 | 20,298 | -9.7% | faster |
| 2048b-batch5 | - | 27,318 | 23,637 | -13.5% | faster |
| 2048b-batch8 | - | 64,407 | 28,201 | -56.2% | faster |
| 256b-alone3 | - | 7,615 | 7,445 | -2.2% | faster |
| 256b-alone5 | - | 12,200 | 11,993 | -1.7% | same |
| 256b-alone8 | - | 19,839 | 19,580 | -1.3% | same |
| 256b-batch3 | - | 4,579 | 3,899 | -14.9% | faster |
| 256b-batch5 | - | 5,676 | 4,409 | -22.3% | faster |
| 256b-batch8 | - | 6,946 | 4,833 | -30.4% | faster |
| 4096b-alone3 | - | 53,190 | 53,014 | -0.3% | same |
| 4096b-alone5 | - | 85,404 | 85,190 | -0.3% | same |
| 4096b-alone8 | - | 132,844 | 132,564 | -0.2% | same |
| 4096b-batch3 | - | 30,032 | 25,215 | -16.0% | faster |
| 4096b-batch5 | - | 36,470 | 28,784 | -21.1% | faster |
| 4096b-batch8 | - | 46,282 | 33,997 | -26.5% | faster |
| 4k-belowf-find | - | 17,644 | 17,352 | -1.7% | same |
| 4k-belowf-serde | - | 91,256 | 91,245 | -0.0% | same |
| 4k-belowf-sonic | - | 54,635 | 54,602 | -0.1% | same |
| 4k-belowf-value | - | 25,223 | 25,288 | +0.3% | same |
| 4k-belowl-find | - | 117,907 | 20,000 | -83.0% | faster |
| 4k-belowl-serde | - | 91,369 | 91,366 | -0.0% | same |
| 4k-belowl-sonic | - | 45,485 | 45,486 | +0.0% | same |
| 4k-belowl-value | - | 26,601 | 26,667 | +0.2% | same |
| 4k-broken-find | - | 28,480 | 20,474 | -28.1% | faster |
| 4k-broken-serde | - | 49,698 | 49,674 | -0.0% | same |
| 4k-broken-sonic | - | 25,486 | 25,486 | -0.0% | same |
| 4k-broken-value | - | 26,203 | 26,199 | -0.0% | same |
| 4k-first4-find | - | 10,106 | 6,184 | -38.8% | faster |
| 4k-first4-many | - | 8,861 | 8,857 | -0.0% | same |
| 4k-first4-serde | - | 92,123 | 92,116 | -0.0% | same |
| 4k-first4-sonic | - | 26,782 | 26,777 | -0.0% | same |
| 4k-first4-value | - | 25,838 | 25,901 | +0.2% | same |
| 4k-get1f-find | - | 5,197 | 4,485 | -13.7% | faster |
| 4k-get1f-many | - | 6,896 | 6,896 | -0.0% | same |
| 4k-get1f-serde | - | 91,255 | 91,238 | -0.0% | same |
| 4k-get1f-sonic | - | 6,376 | 6,378 | +0.0% | same |
| 4k-get1f-value | - | 25,179 | 25,244 | +0.3% | same |
| 4k-get1l-find | - | 28,352 | 19,986 | -29.5% | faster |
| 4k-get1l-many | - | 33,020 | 33,032 | +0.0% | same |
| 4k-get1l-serde | - | 91,367 | 91,361 | -0.0% | same |
| 4k-get1l-sonic | - | 23,811 | 23,811 | +0.0% | same |
| 4k-get1l-value | - | 26,557 | 26,624 | +0.2% | same |
| 4k-last4-find | - | 37,665 | 26,788 | -28.9% | faster |
| 4k-last4-many | - | 33,742 | 33,742 | +0.0% | same |
| 4k-last4-serde | - | 92,698 | 92,704 | +0.0% | same |
| 4k-last4-sonic | - | 92,903 | 92,901 | -0.0% | same |
| 4k-last4-value | - | 30,968 | 31,039 | +0.2% | same |
| 512b-alone3 | - | 15,366 | 15,194 | -1.1% | same |
| 512b-alone5 | - | 24,721 | 24,518 | -0.8% | same |
| 512b-alone8 | - | 38,956 | 38,693 | -0.7% | same |
| 512b-batch3 | - | 9,456 | 8,104 | -14.3% | faster |
| 512b-batch5 | - | 10,989 | 8,830 | -19.6% | faster |
| 512b-batch8 | - | 12,972 | 9,587 | -26.1% | faster |
| 8192b-alone3 | - | 68,524 | 68,349 | -0.3% | same |
| 8192b-alone5 | - | 109,788 | 109,588 | -0.2% | same |
| 8192b-alone8 | - | 166,091 | 165,824 | -0.2% | same |
| 8192b-batch3 | - | 38,668 | 29,856 | -22.8% | faster |
| 8192b-batch5 | - | 45,364 | 31,701 | -30.1% | faster |
| 8192b-batch8 | - | 56,130 | 34,244 | -39.0% | faster |
| build-1000 | - | 9,231,145 | 5,162,023 | -44.1% | faster |
| build-250 | - | 1,999,885 | 1,100,245 | -45.0% | faster |
| build-4000 | - | 41,956,852 | 25,329,853 | -39.6% | faster |
| cold-reads-1000 | - | 12,050,902 | 5,603,879 | -53.5% | faster |
| cold-reads-1000-first | - | 12,048,448 | 5,604,280 | -53.5% | faster |
| cold-reads-1000-sonic-each | - | 34,056,410 | 34,056,437 | +0.0% | same |
| cold-reads-1000-sonic-each-first | - | 34,056,440 | 34,056,442 | +0.0% | same |
| cold-reads-1000-sonic-many | - | 1,021,872 | 1,021,787 | -0.0% | same |
| cold-reads-1000-sonic-many-first | - | 1,021,568 | 1,021,658 | +0.0% | same |
| cold-reads-250 | - | 2,652,097 | 1,246,239 | -53.0% | faster |
| cold-reads-250-first | - | 2,653,757 | 1,246,513 | -53.0% | faster |
| cold-reads-250-sonic-each | - | 8,434,944 | 8,434,941 | -0.0% | same |
| cold-reads-250-sonic-each-first | - | 8,434,936 | 8,434,936 | +0.0% | same |
| cold-reads-250-sonic-many | - | 283,093 | 283,234 | +0.0% | same |
| cold-reads-250-sonic-many-first | - | 283,218 | 283,231 | +0.0% | same |
| cold-reads-8 | - | 159,260 | 78,878 | -50.5% | faster |
| cold-reads-8-first | - | 159,220 | 78,870 | -50.5% | faster |
| cold-reads-8-sonic | - | 162,390 | 162,390 | -0.0% | same |
| cold-reads-8-sonic-first | - | 162,390 | 162,390 | -0.0% | same |
| cold-reads-8-sonic-many | - | 43,404 | 43,393 | -0.0% | same |
| cold-reads-8-sonic-many-first | - | 43,402 | 43,402 | +0.0% | same |
| mid-hit | - | 4,525 | 4,523 | -0.0% | same |
| mid-miss | - | 19,102 | 18,496 | -3.2% | faster |
| mid-miss-planned | - | 4,748 | 4,616 | -2.8% | faster |
| mid-miss-utf8 | - | 19,580 | 18,978 | -3.1% | faster |
| mid-wrong | - | 20,058 | 18,450 | -8.0% | faster |
| mid-wrong-closed | - | 20,070 | 18,464 | -8.0% | faster |
| mid-wrong-planned | - | 4,601 | 4,467 | -2.9% | faster |
| reg12-k1-eager-2048b | - | 567,022 | 22,015 | -96.1% | faster |
| reg12-k1-eager-512b | - | 12,739 | 10,884 | -14.6% | faster |
| reg12-k1-eager-8192b | - | 100,562 | 32,307 | -67.9% | faster |
| reg12-k1-lazy-2048b | - | 6,285 | 5,899 | -6.1% | faster |
| reg12-k1-lazy-512b | - | 3,909 | 3,659 | -6.4% | faster |
| reg12-k1-lazy-8192b | - | 24,181 | 17,098 | -29.3% | faster |
| reg12-k12-eager-2048b | - | 84,423 | 24,533 | -70.9% | faster |
| reg12-k12-eager-512b | - | 15,584 | 10,198 | -34.6% | faster |
| reg12-k12-eager-8192b | - | 66,131 | 32,821 | -50.4% | faster |
| reg12-k12-lazy-2048b | - | 84,123 | 79,297 | -5.7% | faster |
| reg12-k12-lazy-512b | - | 37,639 | 35,412 | -5.9% | faster |
| reg12-k12-lazy-8192b | - | 235,086 | 171,929 | -26.9% | faster |
| reg12-k2-eager-2048b | - | 533,397 | 22,363 | -95.8% | faster |
| reg12-k2-eager-512b | - | 15,307 | 9,011 | -41.1% | faster |
| reg12-k2-eager-8192b | - | 105,697 | 33,075 | -68.7% | faster |
| reg12-k2-lazy-2048b | - | 16,219 | 15,345 | -5.4% | faster |
| reg12-k2-lazy-512b | - | 7,142 | 6,703 | -6.1% | faster |
| reg12-k2-lazy-8192b | - | 45,724 | 31,694 | -30.7% | faster |
| reg16-k1-eager-2048b | - | 761,423 | 22,470 | -97.0% | faster |
| reg16-k1-eager-512b | - | 15,242 | 9,101 | -40.3% | faster |
| reg16-k1-eager-8192b | - | 123,734 | 32,617 | -73.6% | faster |
| reg16-k1-lazy-2048b | - | 6,301 | 5,915 | -6.1% | faster |
| reg16-k1-lazy-512b | - | 3,925 | 3,675 | -6.4% | faster |
| reg16-k1-lazy-8192b | - | 24,197 | 17,115 | -29.3% | faster |
| reg16-k16-eager-2048b | - | 96,749 | 25,447 | -73.7% | faster |
| reg16-k16-eager-512b | - | 18,060 | 10,527 | -41.7% | faster |
| reg16-k16-eager-8192b | - | 77,759 | 33,319 | -57.2% | faster |
| reg16-k16-lazy-2048b | - | 110,144 | 104,305 | -5.3% | faster |
| reg16-k16-lazy-512b | - | 42,233 | 39,918 | -5.5% | faster |
| reg16-k16-lazy-8192b | - | 300,830 | 221,734 | -26.3% | faster |
| reg16-k2-eager-2048b | - | 727,962 | 22,830 | -96.9% | faster |
| reg16-k2-eager-512b | - | 17,721 | 9,264 | -47.7% | faster |
| reg16-k2-eager-8192b | - | 128,903 | 33,464 | -74.0% | faster |
| reg16-k2-lazy-2048b | - | 16,235 | 15,361 | -5.4% | faster |
| reg16-k2-lazy-512b | - | 7,158 | 6,719 | -6.1% | faster |
| reg16-k2-lazy-8192b | - | 45,740 | 31,711 | -30.7% | faster |
| reg2-k1-eager-2048b | - | 21,518 | 19,087 | -11.3% | faster |
| reg2-k1-eager-512b | - | 6,467 | 5,078 | -21.5% | faster |
| reg2-k1-eager-8192b | - | 42,633 | 35,444 | -16.9% | faster |
| reg2-k1-lazy-2048b | - | 6,265 | 5,879 | -6.2% | faster |
| reg2-k1-lazy-512b | - | 3,889 | 3,639 | -6.4% | faster |
| reg2-k1-lazy-8192b | - | 24,161 | 17,079 | -29.3% | faster |
| reg2-k2-eager-2048b | - | 20,112 | 18,557 | -7.7% | faster |
| reg2-k2-eager-512b | - | 8,547 | 7,598 | -11.1% | faster |
| reg2-k2-eager-8192b | - | 35,123 | 29,261 | -16.7% | faster |
| reg2-k2-lazy-2048b | - | 16,199 | 15,325 | -5.4% | faster |
| reg2-k2-lazy-512b | - | 7,122 | 6,683 | -6.2% | faster |
| reg2-k2-lazy-8192b | - | 45,707 | 31,676 | -30.7% | faster |
| reg24-k1-eager-2048b | - | 1,151,147 | 22,318 | -98.1% | faster |
| reg24-k1-eager-512b | - | 20,244 | 9,720 | -52.0% | faster |
| reg24-k1-eager-8192b | - | 170,073 | 32,650 | -80.8% | faster |
| reg24-k1-lazy-2048b | - | 6,312 | 5,926 | -6.1% | faster |
| reg24-k1-lazy-512b | - | 3,936 | 3,686 | -6.4% | faster |
| reg24-k1-lazy-8192b | - | 24,206 | 17,125 | -29.3% | faster |
| reg24-k2-eager-2048b | - | 1,117,576 | 22,660 | -98.0% | faster |
| reg24-k2-eager-512b | - | 22,396 | 9,616 | -57.1% | faster |
| reg24-k2-eager-8192b | - | 174,619 | 33,552 | -80.8% | faster |
| reg24-k2-lazy-2048b | - | 16,246 | 15,372 | -5.4% | faster |
| reg24-k2-lazy-512b | - | 7,170 | 6,730 | -6.1% | faster |
| reg24-k2-lazy-8192b | - | 45,755 | 31,724 | -30.7% | faster |
| reg24-k24-eager-2048b | - | 136,679 | 26,410 | -80.7% | faster |
| reg24-k24-eager-512b | - | 23,016 | 11,182 | -51.4% | faster |
| reg24-k24-eager-8192b | - | 103,664 | 33,604 | -67.6% | faster |
| reg24-k24-lazy-2048b | - | 156,454 | 148,776 | -4.9% | faster |
| reg24-k24-lazy-512b | - | 51,529 | 49,064 | -4.8% | faster |
| reg24-k24-lazy-8192b | - | 466,557 | 348,931 | -25.2% | faster |
| reg3-k1-eager-2048b | - | 24,331 | 20,721 | -14.8% | faster |
| reg3-k1-eager-512b | - | 7,098 | 5,663 | -20.2% | faster |
| reg3-k1-eager-8192b | - | 48,429 | 41,186 | -15.0% | faster |
| reg3-k1-lazy-2048b | - | 6,269 | 5,883 | -6.1% | faster |
| reg3-k1-lazy-512b | - | 3,893 | 3,643 | -6.4% | faster |
| reg3-k1-lazy-8192b | - | 24,166 | 17,083 | -29.3% | faster |
| reg3-k2-eager-2048b | - | 24,273 | 20,665 | -14.9% | faster |
| reg3-k2-eager-512b | - | 9,869 | 8,370 | -15.2% | faster |
| reg3-k2-eager-8192b | - | 53,612 | 32,177 | -40.0% | faster |
| reg3-k2-lazy-2048b | - | 16,203 | 15,329 | -5.4% | faster |
| reg3-k2-lazy-512b | - | 7,126 | 6,687 | -6.2% | faster |
| reg3-k2-lazy-8192b | - | 45,708 | 31,679 | -30.7% | faster |
| reg3-k3-eager-2048b | - | 22,472 | 20,288 | -9.7% | faster |
| reg3-k3-eager-512b | - | 9,444 | 8,094 | -14.3% | faster |
| reg3-k3-eager-8192b | - | 38,657 | 29,847 | -22.8% | faster |
| reg3-k3-lazy-2048b | - | 22,124 | 20,846 | -5.8% | faster |
| reg3-k3-lazy-512b | - | 10,190 | 9,522 | -6.6% | faster |
| reg3-k3-lazy-8192b | - | 62,713 | 45,701 | -27.1% | faster |
| reg32-k1-eager-2048b | - | 1,541,643 | 23,016 | -98.5% | faster |
| reg32-k1-eager-512b | - | 25,232 | 9,789 | -61.2% | faster |
| reg32-k1-eager-8192b | - | 216,346 | 33,252 | -84.6% | faster |
| reg32-k1-lazy-2048b | - | 6,323 | 5,937 | -6.1% | faster |
| reg32-k1-lazy-512b | - | 3,947 | 3,697 | -6.3% | faster |
| reg32-k1-lazy-8192b | - | 24,218 | 17,136 | -29.2% | faster |
| reg32-k2-eager-2048b | - | 1,507,786 | 23,248 | -98.5% | faster |
| reg32-k2-eager-512b | - | 27,154 | 10,051 | -63.0% | faster |
| reg32-k2-eager-8192b | - | 220,812 | 34,190 | -84.5% | faster |
| reg32-k2-lazy-2048b | - | 16,256 | 15,383 | -5.4% | faster |
| reg32-k2-lazy-512b | - | 7,180 | 6,741 | -6.1% | faster |
| reg32-k2-lazy-8192b | - | 45,763 | 31,733 | -30.7% | faster |
| reg32-k32-eager-2048b | - | 162,792 | 27,747 | -83.0% | faster |
| reg32-k32-eager-512b | - | 27,995 | 11,811 | -57.8% | faster |
| reg32-k32-eager-8192b | - | 142,592 | 35,523 | -75.1% | faster |
| reg32-k32-lazy-2048b | - | 202,050 | 192,478 | -4.7% | faster |
| reg32-k32-lazy-512b | - | 59,934 | 57,409 | -4.2% | faster |
| reg32-k32-lazy-8192b | - | 595,855 | 467,069 | -21.6% | faster |
| reg4-k1-eager-2048b | - | 27,143 | 22,355 | -17.6% | faster |
| reg4-k1-eager-512b | - | 7,731 | 6,246 | -19.2% | faster |
| reg4-k1-eager-8192b | - | 54,230 | 46,936 | -13.4% | faster |
| reg4-k1-lazy-2048b | - | 6,273 | 5,887 | -6.1% | faster |
| reg4-k1-lazy-512b | - | 3,897 | 3,647 | -6.4% | faster |
| reg4-k1-lazy-8192b | - | 24,170 | 17,086 | -29.3% | faster |
| reg4-k2-eager-2048b | - | 27,073 | 22,181 | -18.1% | faster |
| reg4-k2-eager-512b | - | 10,767 | 8,738 | -18.9% | faster |
| reg4-k2-eager-8192b | - | 60,151 | 33,035 | -45.1% | faster |
| reg4-k2-lazy-2048b | - | 16,207 | 15,333 | -5.4% | faster |
| reg4-k2-lazy-512b | - | 7,130 | 6,691 | -6.2% | faster |
| reg4-k2-lazy-8192b | - | 45,712 | 31,684 | -30.7% | faster |
| reg4-k4-eager-2048b | - | 24,748 | 21,923 | -11.4% | faster |
| reg4-k4-eager-512b | - | 10,378 | 8,593 | -17.2% | faster |
| reg4-k4-eager-8192b | - | 42,382 | 31,017 | -26.8% | faster |
| reg4-k4-lazy-2048b | - | 29,275 | 27,654 | -5.5% | faster |
| reg4-k4-lazy-512b | - | 14,099 | 13,228 | -6.2% | faster |
| reg4-k4-lazy-8192b | - | 85,148 | 60,936 | -28.4% | faster |
| reg512-k1-eager-2048b | - | 25,017,480 | 25,496 | -99.9% | faster |
| reg512-k1-eager-512b | - | 331,770 | 15,226 | -95.4% | faster |
| reg512-k1-eager-8192b | - | 3,004,066 | 37,696 | -98.7% | faster |
| reg512-k1-lazy-2048b | - | 6,983 | 6,597 | -5.5% | faster |
| reg512-k1-lazy-512b | - | 4,607 | 4,357 | -5.4% | faster |
| reg512-k1-lazy-8192b | - | 24,878 | 17,797 | -28.5% | faster |
| reg512-k2-eager-2048b | - | 25,010,301 | 26,846 | -99.9% | faster |
| reg512-k2-eager-512b | - | 336,217 | 15,605 | -95.4% | faster |
| reg512-k2-eager-8192b | - | 3,018,556 | 38,436 | -98.7% | faster |
| reg512-k2-lazy-2048b | - | 16,916 | 16,043 | -5.2% | faster |
| reg512-k2-lazy-512b | - | 7,841 | 7,401 | -5.6% | faster |
| reg512-k2-lazy-8192b | - | 46,422 | 32,393 | -30.2% | faster |
| reg512-k512-eager-2048b | - | 23,039,131 | 49,438 | -99.8% | faster |
| reg512-k512-eager-512b | - | 385,604 | 30,316 | -92.1% | faster |
| reg512-k512-eager-8192b | - | 3,403,911 | 55,244 | -98.4% | faster |
| reg512-k512-lazy-2048b | - | 19,655,765 | 19,159,500 | -2.5% | faster |
| reg512-k512-lazy-512b | - | 564,319 | 558,190 | -1.1% | same |
| reg512-k512-lazy-8192b | - | 9,119,906 | 8,979,951 | -1.5% | same |
| reg6-k1-eager-2048b | - | 32,774 | 25,628 | -21.8% | faster |
| reg6-k1-eager-512b | - | 8,994 | 7,420 | -17.5% | faster |
| reg6-k1-eager-8192b | - | 65,823 | 58,427 | -11.2% | faster |
| reg6-k1-lazy-2048b | - | 6,281 | 5,895 | -6.1% | faster |
| reg6-k1-lazy-512b | - | 3,905 | 3,655 | -6.4% | faster |
| reg6-k1-lazy-8192b | - | 24,176 | 17,094 | -29.3% | faster |
| reg6-k2-eager-2048b | - | 32,680 | 25,220 | -22.8% | faster |
| reg6-k2-eager-512b | - | 12,570 | 9,478 | -24.6% | faster |
| reg6-k2-eager-8192b | - | 73,234 | 34,761 | -52.5% | faster |
| reg6-k2-lazy-2048b | - | 16,215 | 15,341 | -5.4% | faster |
| reg6-k2-lazy-512b | - | 7,138 | 6,699 | -6.2% | faster |
| reg6-k2-lazy-8192b | - | 45,722 | 31,691 | -30.7% | faster |
| reg6-k6-eager-2048b | - | 29,252 | 24,985 | -14.6% | faster |
| reg6-k6-eager-512b | - | 11,804 | 9,228 | -21.8% | faster |
| reg6-k6-eager-8192b | - | 48,197 | 33,005 | -31.5% | faster |
| reg6-k6-lazy-2048b | - | 42,049 | 39,694 | -5.6% | faster |
| reg6-k6-lazy-512b | - | 19,869 | 18,609 | -6.3% | faster |
| reg6-k6-lazy-8192b | - | 112,405 | 80,783 | -28.1% | faster |
| reg64-k1-eager-2048b | - | 3,087,603 | 19,305 | -99.4% | faster |
| reg64-k1-eager-512b | - | 45,150 | 9,054 | -79.9% | faster |
| reg64-k1-eager-8192b | - | 401,661 | 32,108 | -92.0% | faster |
| reg64-k1-lazy-2048b | - | 6,367 | 5,981 | -6.1% | faster |
| reg64-k1-lazy-512b | - | 3,991 | 3,741 | -6.3% | faster |
| reg64-k1-lazy-8192b | - | 24,263 | 17,181 | -29.2% | faster |
| reg64-k2-eager-2048b | - | 3,067,911 | 20,641 | -99.3% | faster |
| reg64-k2-eager-512b | - | 49,477 | 9,394 | -81.0% | faster |
| reg64-k2-eager-8192b | - | 417,338 | 33,093 | -92.1% | faster |
| reg64-k2-lazy-2048b | - | 16,300 | 15,427 | -5.4% | faster |
| reg64-k2-lazy-512b | - | 7,224 | 6,785 | -6.1% | faster |
| reg64-k2-lazy-8192b | - | 45,808 | 31,778 | -30.6% | faster |
| reg64-k64-eager-2048b | - | 1,102,433 | 31,996 | -97.1% | faster |
| reg64-k64-eager-512b | - | 87,254 | 12,526 | -85.6% | faster |
| reg64-k64-eager-8192b | - | 785,531 | 37,864 | -95.2% | faster |
| reg64-k64-lazy-2048b | - | 1,049,243 | 1,016,114 | -3.2% | faster |
| reg64-k64-lazy-512b | - | 93,547 | 90,781 | -3.0% | faster |
| reg64-k64-lazy-8192b | - | 1,170,842 | 1,035,421 | -11.6% | faster |
| reg8-k1-eager-2048b | - | 371,214 | 28,896 | -92.2% | faster |
| reg8-k1-eager-512b | - | 10,253 | 8,587 | -16.2% | faster |
| reg8-k1-eager-8192b | - | 77,415 | 69,921 | -9.7% | faster |
| reg8-k1-lazy-2048b | - | 6,289 | 5,903 | -6.1% | faster |
| reg8-k1-lazy-512b | - | 3,913 | 3,663 | -6.4% | faster |
| reg8-k1-lazy-8192b | - | 24,185 | 17,103 | -29.3% | faster |
| reg8-k2-eager-2048b | - | 337,989 | 28,253 | -91.6% | faster |
| reg8-k2-eager-512b | - | 14,368 | 10,212 | -28.9% | faster |
| reg8-k2-eager-8192b | - | 86,306 | 36,476 | -57.7% | faster |
| reg8-k2-lazy-2048b | - | 16,222 | 15,348 | -5.4% | faster |
| reg8-k2-lazy-512b | - | 7,146 | 6,707 | -6.1% | faster |
| reg8-k2-lazy-8192b | - | 45,731 | 31,700 | -30.7% | faster |
| reg8-k8-eager-2048b | - | 64,381 | 28,191 | -56.2% | faster |
| reg8-k8-eager-512b | - | 12,960 | 9,577 | -26.1% | faster |
| reg8-k8-eager-8192b | - | 56,120 | 34,236 | -39.0% | faster |
| reg8-k8-lazy-2048b | - | 57,878 | 54,713 | -5.5% | faster |
| reg8-k8-lazy-512b | - | 26,480 | 24,791 | -6.4% | faster |
| reg8-k8-lazy-8192b | - | 156,438 | 112,890 | -27.8% | faster |
| small-hit | - | 3,758 | 3,754 | -0.1% | same |
| small-miss | - | 16,137 | 15,376 | -4.7% | faster |
| small-miss-planned | - | 3,282 | 3,129 | -4.6% | faster |
| small-miss-utf8 | - | 16,458 | 15,702 | -4.6% | faster |
| small-wrong | - | 28,022 | 25,714 | -8.2% | faster |
| small-wrong-closed | - | 28,027 | 25,727 | -8.2% | faster |
| small-wrong-planned | - | 3,206 | 3,075 | -4.1% | faster |
| straddle10-k1-eager-640b | - | 11,478 | 9,717 | -15.3% | faster |
| straddle12-k1-eager-512b | - | 11,387 | 9,515 | -16.4% | faster |
| straddle2-k1-eager-3072b | - | 23,144 | 19,050 | -17.7% | faster |
| straddle4-k1-eager-1536b | - | 26,370 | 21,506 | -18.4% | faster |
| straddle8-k1-eager-896b | - | 103,466 | 13,037 | -87.4% | faster |
| warm-reads-fill-1000 | - | 2,532,181 | 48,067 | -98.1% | faster |
| warm-reads-fill-250 | - | 681,509 | 37,840 | -94.4% | faster |
| warm-reads-fill-8 | - | 82,947 | 32,745 | -60.5% | faster |
| warm-reads-many-1000 | - | 46,147 | 46,151 | +0.0% | same |
| warm-reads-many-250 | - | 38,644 | 38,605 | -0.1% | same |
| warm-reads-many-8 | - | 35,759 | 35,760 | +0.0% | same |
| wide-belowf-find | - | 42,151 | 40,645 | -3.6% | faster |
| wide-belowf-serde | - | 320,654 | 320,713 | +0.0% | same |
| wide-belowf-sonic | - | 5,632 | 5,636 | +0.1% | same |
| wide-belowf-value | - | 79,788 | 79,786 | -0.0% | same |
| wide-belowl-find | - | 266,728 | 44,767 | -83.2% | faster |
| wide-belowl-serde | - | 320,507 | 320,578 | +0.0% | same |
| wide-belowl-sonic | - | 86,409 | 86,411 | +0.0% | same |
| wide-belowl-value | - | 85,437 | 85,435 | -0.0% | same |
| wide-broken-find | - | 52,165 | 44,444 | -14.8% | faster |
| wide-broken-serde | - | 174,951 | 174,952 | +0.0% | same |
| wide-broken-sonic | - | 47,874 | 47,874 | +0.0% | same |
| wide-broken-value | - | 58,576 | 58,576 | +0.0% | same |
| wide-first4-find | - | 3,060 | 2,230 | -27.1% | faster |
| wide-first4-many | - | 3,113 | 3,113 | +0.0% | same |
| wide-first4-serde | - | 321,546 | 321,514 | -0.0% | same |
| wide-first4-sonic | - | 3,787 | 3,787 | +0.0% | same |
| wide-first4-value | - | 80,409 | 80,400 | -0.0% | same |
| wide-get1f-find | - | 670.0 | 612.0 | -8.7% | faster |
| wide-get1f-many | - | 1,136 | 1,140 | +0.4% | same |
| wide-get1f-serde | - | 320,585 | 320,574 | -0.0% | same |
| wide-get1f-sonic | - | 638.0 | 642.0 | +0.6% | same |
| wide-get1f-value | - | 79,740 | 79,740 | +0.0% | same |
| wide-get1l-find | - | 61,909 | 44,721 | -27.8% | faster |
| wide-get1l-many | - | 96,761 | 96,732 | -0.0% | same |
| wide-get1l-serde | - | 320,439 | 320,434 | -0.0% | same |
| wide-get1l-sonic | - | 55,741 | 55,743 | +0.0% | same |
| wide-get1l-value | - | 85,389 | 85,389 | +0.0% | same |
| wide-hit | - | 32,361 | 32,355 | -0.0% | same |
| wide-last4-find | - | 100,592 | 80,365 | -20.1% | faster |
| wide-last4-many | - | 97,417 | 97,595 | +0.2% | same |
| wide-last4-serde | - | 322,424 | 322,426 | +0.0% | same |
| wide-last4-sonic | - | 221,182 | 221,194 | +0.0% | same |
| wide-last4-value | - | 102,408 | 102,416 | +0.0% | same |
| wide-miss | - | 150,910 | 139,661 | -7.5% | faster |
| wide-miss-planned | - | 44,078 | 42,703 | -3.1% | faster |
| wide-miss-utf8 | - | 154,378 | 143,169 | -7.3% | faster |
| wide-wrong | - | 22,715 | 21,076 | -7.2% | faster |
| wide-wrong-closed | - | 22,729 | 21,089 | -7.2% | faster |
| wide-wrong-planned | - | 42,038 | 40,488 | -3.7% | faster |
| wideN-belowf-find | - | 42,152 | 40,645 | -3.6% | faster |
| wideN-belowf-serde | - | 320,617 | 320,597 | -0.0% | same |
| wideN-belowf-sonic | - | 5,632 | 5,632 | -0.0% | same |
| wideN-belowf-value | - | 79,786 | 79,786 | +0.0% | same |
| wideN-belowl-find | - | 266,740 | 44,767 | -83.2% | faster |
| wideN-belowl-serde | - | 320,495 | 320,646 | +0.0% | same |
| wideN-belowl-sonic | - | 86,410 | 86,410 | +0.0% | same |
| wideN-belowl-value | - | 85,435 | 85,435 | -0.0% | same |
| wideN-broken-find | - | 52,168 | 44,444 | -14.8% | faster |
| wideN-broken-serde | - | 175,078 | 175,063 | -0.0% | same |
| wideN-broken-sonic | - | 47,874 | 47,874 | +0.0% | same |
| wideN-broken-value | - | 58,570 | 58,570 | +0.0% | same |
| wideN-first4-find | - | 3,060 | 2,230 | -27.1% | faster |
| wideN-first4-many | - | 3,110 | 3,109 | -0.0% | same |
| wideN-first4-serde | - | 321,595 | 321,574 | -0.0% | same |
| wideN-first4-sonic | - | 3,783 | 3,796 | +0.3% | same |
| wideN-first4-value | - | 80,400 | 80,400 | -0.0% | same |
| wideN-get1f-find | - | 670.0 | 612.0 | -8.7% | faster |
| wideN-get1f-many | - | 1,136 | 1,141 | +0.4% | same |
| wideN-get1f-serde | - | 320,628 | 320,595 | -0.0% | same |
| wideN-get1f-sonic | - | 638.0 | 638.0 | +0.0% | same |
| wideN-get1f-value | - | 79,740 | 79,740 | +0.0% | same |
| wideN-get1l-find | - | 61,907 | 44,721 | -27.8% | faster |
| wideN-get1l-many | - | 96,725 | 96,696 | -0.0% | same |
| wideN-get1l-serde | - | 320,492 | 320,479 | -0.0% | same |
| wideN-get1l-sonic | - | 55,741 | 55,741 | +0.0% | same |
| wideN-get1l-value | - | 85,389 | 85,389 | +0.0% | same |
| wideN-last4-find | - | 100,590 | 80,365 | -20.1% | faster |
| wideN-last4-many | - | 97,475 | 97,532 | +0.1% | same |
| wideN-last4-serde | - | 322,514 | 322,474 | -0.0% | same |
| wideN-last4-sonic | - | 221,185 | 221,181 | -0.0% | same |
| wideN-last4-value | - | 102,413 | 102,409 | -0.0% | same |

## instr_grok_list

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cold-5424 | - | 3,996,948 | 2,775,785 | -30.6% | faster |
| cold-5424-first | - | 3,996,934 | 2,774,714 | -30.6% | faster |
| cold-5424-regex | - | 2,124,945 | 2,709,456 | +27.5% | slower |
| cold-5424-regex-first | - | 2,125,159 | 2,708,726 | +27.5% | slower |
| cold-list | - | 53,550,278 | 29,638,749 | -44.7% | faster |
| cold-list-first | - | 53,578,855 | 29,634,432 | -44.7% | faster |
| cold-list-regex | - | 11,949,133 | 11,938,026 | -0.1% | same |
| cold-list-regex-first | - | 11,936,472 | 11,937,129 | +0.0% | same |
| each | - | 2,096 | 2,187 | +4.3% | slower |
| each-miss | - | 812.0 | 822.2 | +1.3% | same |
| grippo | - | 4,457 | 1,734 | -61.1% | faster, loses to iso_level_message-other by 1104.6% |
| grippo-miss | - | 707.1 | 578.0 | -18.3% | faster |
| held | - | 2,556 | 2,401 | -6.1% | faster |
| regex | - | 4,387 | 4,387 | -0.0% | same |
| regex-5424 | - | 17,887 | 18,126 | +1.3% | same |
| regex-5424-sd | - | 17,388 | 17,742 | +2.0% | slower |
| regex-miss | - | 1,254 | 1,254 | +0.0% | same |
| rfc5424 | - | 9,168 | 3,664 | -60.0% | faster |
| rfc5424-sd | - | 16,426 | 3,550 | -78.4% | faster |

## instr_hostile

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| fields-walk-400000 | - | 1,304,837,883 | 1,256,083,307 | -3.7% | faster |
| fields-walk-50000 | - | 147,565,626 | 141,793,691 | -3.9% | faster |
| octet-digits-131072 | - | 60,177,973,499 | 41,024,673 | -99.9% | faster |
| octet-digits-16384 | - | 945,575,925 | 5,127,324 | -99.5% | faster |
| snappy-raw-4096 | - | 5,038 | 5,046 | +0.2% | same |
| snappy-raw-65536 | - | 73,216 | 73,224 | +0.0% | same |
| yaml-anchors-400 | - | 9,040,942 | 9,219,072 | +2.0% | same |
| yaml-anchors-50 | - | 1,152,109 | 1,158,734 | +0.6% | same |

## instr_http

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| grippo | - | 16,291 | 12,224 | -25.0% | faster |
| httparse | - | 14,768 | 14,393 | -2.5% | faster |

## instr_ini

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| configparser | - | 1,320,667 | 1,321,311 | +0.0% | same |
| grippo | - | 1,314,734 | 1,315,261 | +0.0% | same |

## instr_int

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| floor | - | 609.0 | 548.0 | -10.0% | faster |
| int/1 | - | 731.0 | 685.0 | -6.3% | faster |
| int/10 | - | 878.0 | 731.0 | -16.7% | faster |
| int/13 | - | 935.0 | 761.0 | -18.6% | faster |
| int/16 | - | 1,013 | 741.0 | -26.9% | faster |
| int/18 | - | 1,002 | 785.0 | -21.7% | faster |
| int/2 | - | 769.0 | 720.0 | -6.4% | faster |
| int/3 | - | 798.0 | 740.0 | -7.3% | faster |
| int/4 | - | 827.0 | 769.0 | -7.0% | faster |
| int/6 | - | 885.0 | 809.0 | -8.6% | faster |
| int/7 | - | 913.0 | 829.0 | -9.2% | faster |
| int/8 | - | 840.0 | 707.0 | -15.8% | faster |

## instr_json_frame

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| array | - | 4,377 | 4,312 | -1.5% | same |
| array-chunk | - | 948,534 | 899,494 | -5.2% | faster |
| array-reuse | - | 4,561 | 4,484 | -1.7% | same |
| array-serde | - | 29,756 | 29,756 | +0.0% | same |
| array-serde-chunk | - | 7,856,136 | 7,856,138 | +0.0% | same |
| concat | - | 4,262 | 4,098 | -3.9% | faster |
| concat-chunk | - | 934,099 | 888,785 | -4.9% | faster |
| concat-hand | - | 35,707 | 35,707 | +0.0% | same |
| concat-hand-chunk | - | 9,117,717 | 9,117,720 | +0.0% | same |
| concat-reuse | - | 4,125 | 3,945 | -4.3% | faster |
| concat-serde | - | 14,279 | 14,279 | +0.0% | same |
| concat-serde-chunk | - | 3,732,704 | 3,732,702 | -0.0% | same |
| counted | - | 707.2 | 277.4 | -60.8% | faster |
| counted-chunk | - | 89,097 | 25,666 | -71.2% | faster |
| counted-hand | - | 112.4 | 112.4 | +0.0% | same |
| counted-hand-checked | - | 109.5 | 109.5 | +0.0% | same |
| counted-hand-checked-chunk | - | 22,574 | 22,574 | +0.0% | same |
| counted-hand-chunk | - | 23,479 | 23,479 | +0.0% | same |
| counted-parse | - | 209.2 | 209.2 | +0.0% | same |
| counted-parse-chunk | - | 50,456 | 50,456 | +0.0% | same |
| counted-reuse | - | 576.2 | 243.4 | -57.8% | faster |
| file | - | 13,277 | 3,558 | -73.2% | faster |
| file-many | - | 15,290 | 15,290 | -0.0% | same |
| file-struct | - | 22,909 | 22,909 | -0.0% | same |
| lf | - | 882.4 | 303.7 | -65.6% | faster |
| lf-chunk | - | 42,706 | 27,318 | -36.0% | faster |
| lf-memchr | - | 136.4 | 136.2 | -0.1% | same |
| lf-memchr-chunk | - | 22,673 | 22,673 | -0.0% | same |
| lf-memchr-vec | - | 170.4 | 170.2 | -0.1% | same |
| lf-memchr-vec-chunk | - | 27,632 | 27,632 | +0.0% | same |
| lf-ndjson | - | 1,091 | 754.2 | -30.9% | faster |
| lf-ndjson-chunk | - | 99,832 | 149,954 | +50.2% | slower |
| lf-ndjson-memchr | - | 345.0 | 345.1 | +0.0% | same |
| lf-ndjson-memchr-chunk | - | 79,768 | 79,770 | +0.0% | same |
| lf-ndjson-memchr-vec | - | 379.0 | 379.1 | +0.0% | same |
| lf-ndjson-memchr-vec-chunk | - | 84,729 | 84,741 | +0.0% | same |
| lf-ndjson-reuse | - | 786.0 | 719.7 | -8.4% | faster |
| lf-ndjson-scanner-chunk | - | 82,576 | 162,195 | +96.4% | slower |
| lf-reuse | - | 577.4 | 269.7 | -53.3% | faster |
| lf-scanner-chunk | - | 25,468 | 22,084 | -13.3% | faster |
| nul | - | 854.4 | 293.8 | -65.6% | faster |
| nul-chunk | - | 41,741 | 25,522 | -38.9% | faster |
| nul-memchr | - | 137.4 | 137.2 | -0.1% | same |
| nul-memchr-chunk | - | 22,674 | 22,674 | +0.0% | same |
| nul-memchr-vec | - | 170.4 | 170.2 | -0.1% | same |
| nul-memchr-vec-chunk | - | 27,632 | 27,632 | +0.0% | same |
| nul-reuse | - | 569.4 | 259.8 | -54.4% | faster |
| nul-scanner-chunk | - | 25,144 | 17,978 | -28.5% | faster |
| pointer | - | 5,095 | 4,798 | -5.8% | faster |
| seq | - | 4,646 | 4,345 | -6.5% | faster |
| seq-chunk | - | 1,009,706 | 964,574 | -4.5% | faster |
| seq-hand | - | 424.8 | 424.7 | -0.0% | same |
| seq-hand-chunk | - | 87,342 | 87,343 | +0.0% | same |
| seq-reuse | - | 4,529 | 4,214 | -7.0% | faster |
| seq-split-serde | - | 14,624 | 14,624 | -0.0% | same |
| seq-split-serde-chunk | - | 3,856,636 | 3,856,638 | +0.0% | same |
| seq-split-sonic | - | 10,754 | 10,754 | -0.0% | same |
| seq-split-sonic-chunk | - | 2,871,363 | 2,871,365 | +0.0% | same |

## instr_line_end_d

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| d27-fancy | - | 21,268 | 21,451 | +0.9% | same |
| d27-fancy-m | - | 21,430 | 21,616 | +0.9% | same |
| d27-fancy-z | - | 465,206 | 428,846 | -7.8% | faster |
| d27-java | - | 63,171 | 18,490 | -70.7% | faster |
| d27-pcre | - | 44,231 | 16,942 | -61.7% | faster |
| d37-fancy | - | 16,814 | 16,937 | +0.7% | same |
| d37-fancy-m | - | 16,818 | 16,941 | +0.7% | same |
| d37-fancy-z | - | 4,554,169 | 4,210,426 | -7.5% | faster |
| d37-java | - | 25,268 | 15,832 | -37.3% | faster |
| d37-pcre | - | 24,674 | 15,854 | -35.7% | faster |
| d47-fancy | - | 20,860 | 21,049 | +0.9% | same |
| d47-fancy-m | - | 20,984 | 21,173 | +0.9% | same |
| d47-fancy-z | - | 159,205 | 120,624 | -24.2% | faster |
| d47-java | - | 28,391 | 16,437 | -42.1% | faster |
| d47-pcre | - | 26,541 | 16,437 | -38.1% | faster |

## instr_lines

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cut | - | 455.9 | 451.9 | -0.9% | same |
| cut-sonic | - | 5,293 | 5,293 | +0.0% | same |
| depth-cut | - | 303.2 | 303.2 | +0.0% | same |
| depth-flat-4096 | - | 4,752 | 4,752 | +0.0% | same |
| depth-nested-4096 | - | 4,756 | 4,756 | +0.0% | same |
| flat-1024 | - | 4,712 | 4,640 | -1.5% | same |
| flat-256 | - | 3,764 | 3,692 | -1.9% | same |
| flat-4096 | - | 8,504 | 8,432 | -0.8% | same |
| flat-64 | - | 3,536 | 3,467 | -1.9% | same |
| measures | - | 6,110 | 6,085 | -0.4% | same |
| nested-1024 | - | 8,955 | 8,889 | -0.7% | same |
| nested-256 | - | 8,007 | 7,941 | -0.8% | same |
| nested-256-sonic | - | 3,491 | 3,491 | +0.0% | same |
| nested-4096 | - | 12,747 | 12,681 | -0.5% | same |

## instr_one

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| absent/hand | - | 2,712 | 2,712 | +0.0% | same |
| absent/lowered | - | 306.0 | 311.0 | +1.6% | same |
| below_first/hand | - | 2,961 | 2,961 | +0.0% | same |
| below_first/lowered | - | 811.0 | 799.0 | -1.5% | same |
| below_second/hand | - | 3,238 | 3,238 | +0.0% | same |
| below_second/lowered | - | 919.0 | 906.0 | -1.4% | same |
| wide_absent/hand | - | 6,778 | 6,778 | +0.0% | same |
| wide_absent/lowered | - | 478.0 | 475.0 | -0.6% | same |
| wide_below/hand | - | 6,838 | 6,838 | +0.0% | same |
| wide_below/lowered | - | 3,460 | 3,349 | -3.2% | faster |
| wrong/hand | - | 4,714 | 4,714 | +0.0% | same |
| wrong/lowered | - | 702.0 | 709.0 | +1.0% | same |

## instr_open

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| json-mid-find | - | 4,309 | 4,308 | -0.0% | same |
| json-mid-valid | - | 12,220 | 12,047 | -1.4% | same |
| json-wide-find | - | 31,057 | 31,061 | +0.0% | same |
| json-wide-valid | - | 128,804 | 103,969 | -19.3% | faster |
| xml-find | - | 2,435 | 2,428 | -0.3% | same |
| xml-walk | - | 57,924 | 58,913 | +1.7% | same |

## instr_pairs

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| forti-body-logfmt | - | 14,468 | 6,661 | -54.0% | faster |
| forti-body-pairs | - | 5,910 | 4,579 | -22.5% | faster |
| forti-grok | - | 2,777 | 2,764 | -0.5% | same |
| forti-logfmt | - | 46,162 | 13,107 | -71.6% | faster |
| forti-pairs | - | 6,301 | 4,920 | -21.9% | faster |
| forti-regex | - | 87,470 | 87,470 | +0.0% | same |
| query | - | 1,898 | 1,670 | -12.0% | faster |
| query-form | - | 2,655 | 2,655 | +0.0% | same |
| query-split | - | 2,494 | 2,494 | +0.0% | same |
| sd | - | 1,573 | 1,243 | -21.0% | faster |
| sd-long | - | 411,088 | 12,731 | -96.9% | faster |
| sd-long-split | - | 11,843 | 11,835 | -0.1% | same |
| sd-none | - | 734.4 | 742.4 | +1.1% | same |
| sd-split | - | 577.5 | 577.5 | +0.0% | same |

## instr_paths_small

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| json-deep-digest | - | 12.0 | 12.0 | +0.0% | same |
| json-deep-idx-many | - | 7,854 | 7,856 | +0.0% | same |
| json-deep-idx-paths | - | 3,479 | 2,930 | -15.8% | faster |
| json-deep-idx-sonic | - | 5,900 | 5,900 | +0.0% | same |
| json-deep-idx-value | - | 12,854 | 12,855 | +0.0% | same |
| json-deep-idx-walk | - | 2,987 | 2,752 | -7.9% | faster |
| json-deep-mask-many | - | 21,055 | 21,053 | -0.0% | same |
| json-deep-mask-sonic | - | 26,468 | 26,469 | +0.0% | same |
| json-deep-mask-value | - | 34,391 | 34,395 | +0.0% | same |
| json-deep-nest-many | - | 2,253 | 2,254 | +0.1% | same |
| json-deep-nest-paths | - | 1,644 | 1,179 | -28.3% | faster |
| json-deep-nest-sonic | - | 1,262 | 1,261 | -0.0% | same |
| json-deep-nest-value | - | 7,971 | 7,972 | +0.0% | same |
| json-deep-nest-walk | - | 1,165 | 1,020 | -12.4% | faster |
| json-mid-digest | - | 12.0 | 12.0 | +0.0% | same |
| json-mid-first4-find | - | 4,812 | 3,672 | -23.7% | faster |
| json-mid-first4-find-each | - | 6,768 | 6,222 | -8.1% | faster |
| json-mid-first4-keys | - | 4,771 | 3,809 | -20.2% | faster |
| json-mid-first4-many | - | 5,150 | 5,148 | -0.0% | same |
| json-mid-first4-many-u | - | 4,987 | 4,985 | -0.0% | same |
| json-mid-first4-paths | - | 3,874 | 2,322 | -40.1% | faster |
| json-mid-first4-sonic | - | 7,851 | 7,852 | +0.0% | same |
| json-mid-first4-sonic-u | - | 5,254 | 5,256 | +0.0% | same |
| json-mid-first4-value | - | 7,344 | 7,342 | -0.0% | same |
| json-mid-first4-walk | - | 2,170 | 1,754 | -19.2% | faster |
| json-mid-get0-find | - | 1,094 | 1,094 | +0.0% | same |
| json-mid-get0-find-each | - | 976.4 | 980.0 | +0.4% | same |
| json-mid-get0-keys | - | 3,328 | 3,160 | -5.0% | faster |
| json-mid-get0-many | - | 8,200 | 8,202 | +0.0% | same |
| json-mid-get0-many-u | - | 4,170 | 4,170 | +0.0% | same |
| json-mid-get0-paths | - | 3,136 | 2,920 | -6.9% | faster |
| json-mid-get0-sonic | - | 10,258 | 10,258 | +0.0% | same |
| json-mid-get0-sonic-u | - | 6,356 | 6,356 | +0.0% | same |
| json-mid-get0-value | - | 6,871 | 6,871 | +0.0% | same |
| json-mid-get0-walk | - | 2,984 | 2,820 | -5.5% | faster |
| json-mid-get1f-find | - | 694.7 | 619.9 | -10.8% | faster |
| json-mid-get1f-find-each | - | 616.8 | 508.7 | -17.5% | faster |
| json-mid-get1f-keys | - | 3,589 | 3,221 | -10.3% | faster |
| json-mid-get1f-many | - | 1,293 | 1,293 | +0.0% | same |
| json-mid-get1f-many-u | - | 1,172 | 1,172 | -0.0% | same |
| json-mid-get1f-paths | - | 1,044 | 637.8 | -38.9% | faster |
| json-mid-get1f-sonic | - | 766.4 | 766.8 | +0.1% | same |
| json-mid-get1f-sonic-u | - | 654.7 | 655.0 | +0.0% | same |
| json-mid-get1f-value | - | 6,707 | 6,706 | -0.0% | same |
| json-mid-get1f-walk | - | 548.6 | 500.4 | -8.8% | faster |
| json-mid-get1l-find | - | 5,280 | 5,122 | -3.0% | faster |
| json-mid-get1l-find-each | - | 5,292 | 5,032 | -4.9% | faster |
| json-mid-get1l-keys | - | 3,710 | 3,314 | -10.7% | faster |
| json-mid-get1l-many | - | 8,369 | 8,370 | +0.0% | same |
| json-mid-get1l-many-u | - | 5,084 | 5,084 | -0.0% | same |
| json-mid-get1l-paths | - | 3,560 | 3,019 | -15.2% | faster |
| json-mid-get1l-sonic | - | 6,473 | 6,473 | -0.0% | same |
| json-mid-get1l-sonic-u | - | 3,156 | 3,155 | -0.0% | same |
| json-mid-get1l-value | - | 6,936 | 6,934 | -0.0% | same |
| json-mid-get1l-walk | - | 3,090 | 2,851 | -7.7% | faster |
| json-mid-get4-find | - | 5,085 | 4,393 | -13.6% | faster |
| json-mid-get4-find-each | - | 4,562 | 4,290 | -6.0% | faster |
| json-mid-get4-keys | - | 4,818 | 3,741 | -22.3% | faster |
| json-mid-get4-many | - | 6,040 | 6,040 | -0.0% | same |
| json-mid-get4-many-u | - | 3,492 | 3,494 | +0.1% | same |
| json-mid-get4-parse | - | 18,892 | 18,197 | -3.7% | faster |
| json-mid-get4-paths | - | 4,042 | 2,431 | -39.9% | faster |
| json-mid-get4-sonic | - | 5,422 | 5,422 | +0.0% | same |
| json-mid-get4-sonic-u | - | 2,476 | 2,476 | +0.0% | same |
| json-mid-get4-value | - | 7,020 | 7,020 | -0.0% | same |
| json-mid-get4-walk | - | 2,371 | 2,161 | -8.8% | faster |
| json-mid-keys-read | - | 3,128 | 2,961 | -5.4% | faster |
| json-mid-last4-find | - | 8,484 | 6,585 | -22.4% | faster |
| json-mid-last4-find-each | - | 16,515 | 15,673 | -5.1% | faster |
| json-mid-last4-keys | - | 5,128 | 4,109 | -19.9% | faster |
| json-mid-last4-many | - | 9,022 | 9,022 | +0.0% | same |
| json-mid-last4-many-u | - | 7,094 | 7,095 | +0.0% | same |
| json-mid-last4-paths | - | 5,522 | 3,828 | -30.7% | faster |
| json-mid-last4-sonic | - | 19,895 | 19,894 | -0.0% | same |
| json-mid-last4-sonic-u | - | 9,579 | 9,578 | -0.0% | same |
| json-mid-last4-value | - | 7,883 | 7,880 | -0.0% | same |
| json-mid-last4-walk | - | 3,809 | 3,240 | -15.0% | faster |
| json-mid-skip | - | 5,728 | 5,728 | +0.0% | same |
| json-mid-value | - | 6,550 | 6,550 | +0.0% | same |
| json-small-digest | - | 12.0 | 12.0 | +0.0% | same |
| json-small-first4-find | - | 5,592 | 3,882 | -30.6% | faster |
| json-small-first4-find-each | - | 10,212 | 9,036 | -11.5% | faster |
| json-small-first4-keys | - | 4,650 | 3,162 | -32.0% | faster |
| json-small-first4-many | - | 5,196 | 5,197 | +0.0% | same |
| json-small-first4-many-u | - | 4,994 | 4,995 | +0.0% | same |
| json-small-first4-paths | - | 5,292 | 2,726 | -48.5% | faster |
| json-small-first4-sonic | - | 9,836 | 9,836 | -0.0% | same |
| json-small-first4-sonic-u | - | 6,150 | 6,151 | +0.0% | same |
| json-small-first4-value | - | 5,034 | 5,030 | -0.1% | same |
| json-small-first4-walk | - | 2,619 | 2,034 | -22.4% | faster |
| json-small-get0-find | - | 1,781 | 1,732 | -2.7% | faster |
| json-small-get0-find-each | - | 1,659 | 1,610 | -3.0% | faster |
| json-small-get0-keys | - | 2,138 | 1,811 | -15.3% | faster |
| json-small-get0-many | - | 4,443 | 4,443 | +0.0% | same |
| json-small-get0-many-u | - | 2,631 | 2,631 | -0.0% | same |
| json-small-get0-paths | - | 2,163 | 1,806 | -16.5% | faster |
| json-small-get0-sonic | - | 6,849 | 6,849 | +0.0% | same |
| json-small-get0-sonic-u | - | 5,202 | 5,202 | +0.0% | same |
| json-small-get0-value | - | 4,420 | 4,420 | +0.0% | same |
| json-small-get0-walk | - | 2,011 | 1,706 | -15.2% | faster |
| json-small-get1f-find | - | 1,122 | 977.3 | -12.9% | faster |
| json-small-get1f-find-each | - | 1,044 | 866.7 | -17.0% | faster |
| json-small-get1f-keys | - | 3,446 | 2,442 | -29.1% | faster |
| json-small-get1f-many | - | 1,519 | 1,519 | +0.0% | same |
| json-small-get1f-many-u | - | 1,388 | 1,388 | -0.0% | same |
| json-small-get1f-paths | - | 2,168 | 910.2 | -58.0% | faster |
| json-small-get1f-sonic | - | 1,009 | 1,009 | -0.0% | same |
| json-small-get1f-sonic-u | - | 892.0 | 891.9 | -0.0% | same |
| json-small-get1f-value | - | 4,371 | 4,370 | -0.0% | same |
| json-small-get1f-walk | - | 698.1 | 745.8 | +6.8% | slower |
| json-small-get1l-find | - | 3,580 | 3,339 | -6.7% | faster |
| json-small-get1l-find-each | - | 3,508 | 3,236 | -7.7% | faster |
| json-small-get1l-keys | - | 2,523 | 2,058 | -18.4% | faster |
| json-small-get1l-many | - | 4,618 | 4,615 | -0.1% | same |
| json-small-get1l-many-u | - | 2,979 | 2,979 | +0.0% | same |
| json-small-get1l-paths | - | 2,586 | 2,016 | -22.0% | faster |
| json-small-get1l-sonic | - | 3,565 | 3,565 | +0.0% | same |
| json-small-get1l-sonic-u | - | 1,924 | 1,925 | +0.0% | same |
| json-small-get1l-value | - | 4,494 | 4,492 | -0.0% | same |
| json-small-get1l-walk | - | 2,120 | 1,723 | -18.7% | faster |
| json-small-get4-find | - | 5,025 | 3,752 | -25.3% | faster |
| json-small-get4-find-each | - | 7,274 | 6,523 | -10.3% | faster |
| json-small-get4-keys | - | 4,272 | 3,009 | -29.6% | faster |
| json-small-get4-many | - | 4,946 | 4,945 | -0.0% | same |
| json-small-get4-many-u | - | 3,520 | 3,519 | -0.0% | same |
| json-small-get4-parse | - | 12,328 | 11,016 | -10.6% | faster |
| json-small-get4-paths | - | 4,762 | 2,496 | -47.6% | faster |
| json-small-get4-sonic | - | 7,179 | 7,179 | -0.0% | same |
| json-small-get4-sonic-u | - | 3,834 | 3,834 | -0.0% | same |
| json-small-get4-value | - | 4,849 | 4,846 | -0.1% | same |
| json-small-get4-walk | - | 2,501 | 1,976 | -21.0% | faster |
| json-small-keys-read | - | 2,009 | 1,682 | -16.3% | faster |
| json-small-last4-find | - | 5,651 | 3,941 | -30.3% | faster |
| json-small-last4-find-each | - | 10,338 | 9,178 | -11.2% | faster |
| json-small-last4-keys | - | 4,656 | 3,168 | -32.0% | faster |
| json-small-last4-many | - | 5,266 | 5,267 | +0.0% | same |
| json-small-last4-many-u | - | 5,050 | 5,048 | -0.0% | same |
| json-small-last4-paths | - | 5,326 | 2,757 | -48.2% | faster |
| json-small-last4-sonic | - | 10,000 | 10,000 | -0.0% | same |
| json-small-last4-sonic-u | - | 6,244 | 6,243 | -0.0% | same |
| json-small-last4-value | - | 5,046 | 5,043 | -0.1% | same |
| json-small-last4-walk | - | 2,651 | 2,064 | -22.1% | faster |
| json-small-skip | - | 3,381 | 3,381 | +0.0% | same |
| json-small-value | - | 4,215 | 4,215 | +0.0% | same |
| json-wide-digest | - | 12.0 | 12.0 | +0.0% | same |
| json-wide-first4-find | - | 3,060 | 2,230 | -27.1% | faster |
| json-wide-first4-find-each | - | 3,622 | 3,325 | -8.2% | faster |
| json-wide-first4-keys | - | 73,646 | 63,176 | -14.2% | faster |
| json-wide-first4-many | - | 3,218 | 3,219 | +0.0% | same |
| json-wide-first4-many-u | - | 3,099 | 3,095 | -0.1% | same |
| json-wide-first4-paths | - | 3,253 | 1,946 | -40.2% | faster |
| json-wide-first4-sonic | - | 4,025 | 4,021 | -0.1% | same |
| json-wide-first4-sonic-u | - | 3,258 | 3,254 | -0.1% | same |
| json-wide-first4-value | - | 80,586 | 80,591 | +0.0% | same |
| json-wide-first4-walk | - | 1,807 | 1,448 | -19.9% | faster |
| json-wide-get0-find | - | 7,904 | 7,926 | +0.3% | same |
| json-wide-get0-find-each | - | 7,865 | 7,815 | -0.6% | same |
| json-wide-get0-keys | - | 76,073 | 66,143 | -13.1% | faster |
| json-wide-get0-many | - | 100,828 | 100,836 | +0.0% | same |
| json-wide-get0-many-u | - | 77,286 | 77,390 | +0.1% | same |
| json-wide-get0-paths | - | 55,482 | 44,643 | -19.5% | faster |
| json-wide-get0-sonic | - | 85,440 | 85,436 | -0.0% | same |
| json-wide-get0-sonic-u | - | 63,235 | 63,231 | -0.0% | same |
| json-wide-get0-value | - | 85,816 | 85,824 | +0.0% | same |
| json-wide-get0-walk | - | 55,330 | 44,543 | -19.5% | faster |
| json-wide-get1f-find | - | 670.0 | 612.0 | -8.7% | faster |
| json-wide-get1f-find-each | - | 592.0 | 501.0 | -15.4% | faster |
| json-wide-get1f-keys | - | 72,797 | 62,582 | -14.0% | faster |
| json-wide-get1f-many | - | 1,200 | 1,199 | -0.1% | same |
| json-wide-get1f-many-u | - | 1,107 | 1,112 | +0.5% | same |
| json-wide-get1f-paths | - | 1,129 | 690.0 | -38.9% | faster |
| json-wide-get1f-sonic | - | 684.0 | 684.0 | +0.0% | same |
| json-wide-get1f-sonic-u | - | 596.0 | 596.0 | +0.0% | same |
| json-wide-get1f-value | - | 79,943 | 79,952 | +0.0% | same |
| json-wide-get1f-walk | - | 558.0 | 540.0 | -3.2% | faster |
| json-wide-get1l-find | - | 62,881 | 44,721 | -28.9% | faster |
| json-wide-get1l-find-each | - | 61,408 | 45,163 | -26.5% | faster |
| json-wide-get1l-keys | - | 75,892 | 65,912 | -13.2% | faster |
| json-wide-get1l-many | - | 101,095 | 101,028 | -0.1% | same |
| json-wide-get1l-many-u | - | 77,501 | 77,492 | -0.0% | same |
| json-wide-get1l-paths | - | 55,333 | 44,345 | -19.9% | faster |
| json-wide-get1l-sonic | - | 56,727 | 56,725 | -0.0% | same |
| json-wide-get1l-sonic-u | - | 33,378 | 33,376 | -0.0% | same |
| json-wide-get1l-value | - | 85,422 | 85,428 | +0.0% | same |
| json-wide-get1l-walk | - | 55,069 | 44,201 | -19.7% | faster |
| json-wide-get4-find | - | 100,696 | 80,546 | -20.0% | faster |
| json-wide-get4-find-each | - | 248,735 | 184,461 | -25.8% | faster |
| json-wide-get4-keys | - | 87,392 | 76,769 | -12.2% | faster |
| json-wide-get4-many | - | 101,852 | 101,998 | +0.1% | same |
| json-wide-get4-many-u | - | 78,446 | 78,601 | +0.2% | same |
| json-wide-get4-parse | - | 178,524 | 171,655 | -3.8% | faster |
| json-wide-get4-paths | - | 63,381 | 51,491 | -18.8% | faster |
| json-wide-get4-sonic | - | 224,614 | 224,610 | -0.0% | same |
| json-wide-get4-sonic-u | - | 131,752 | 131,748 | -0.0% | same |
| json-wide-get4-value | - | 102,237 | 102,236 | -0.0% | same |
| json-wide-get4-walk | - | 61,706 | 51,002 | -17.3% | faster |
| json-wide-keys-read | - | 72,261 | 62,335 | -13.7% | faster |
| json-wide-last4-find | - | 100,592 | 80,365 | -20.1% | faster |
| json-wide-last4-find-each | - | 249,370 | 184,634 | -26.0% | faster |
| json-wide-last4-keys | - | 87,439 | 76,855 | -12.1% | faster |
| json-wide-last4-many | - | 101,857 | 101,824 | -0.0% | same |
| json-wide-last4-many-u | - | 78,557 | 78,685 | +0.2% | same |
| json-wide-last4-paths | - | 63,443 | 51,626 | -18.6% | faster |
| json-wide-last4-sonic | - | 225,201 | 225,200 | -0.0% | same |
| json-wide-last4-sonic-u | - | 132,277 | 132,276 | -0.0% | same |
| json-wide-last4-value | - | 102,478 | 102,489 | +0.0% | same |
| json-wide-last4-walk | - | 61,924 | 51,113 | -17.5% | faster |
| json-wide-skip | - | 46,521 | 46,521 | +0.0% | same |
| json-wide-value | - | 79,811 | 79,820 | +0.0% | same |

## instr_scrub

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| argument-path | - | 11,862 | 10,015 | -15.6% | faster |
| argument-words | - | 23,052 | 18,496 | -19.8% | faster |
| cold-scrub | - | 483,151,825 | 522,281,345 | +8.1% | slower |
| cold-scrub-clean | - | 484,605,347 | 520,922,748 | +7.5% | slower |
| cold-scrub-clean-first | - | 485,966,616 | 527,456,462 | +8.5% | slower |
| cold-scrub-first | - | 487,421,810 | 527,445,264 | +8.2% | slower |
| cold-scrub-gated | - | 42,332,134 | 43,061,662 | +1.7% | same |
| cold-scrub-gated-clean | - | 35,966,766 | 36,673,840 | +2.0% | same |
| cold-scrub-gated-clean-first | - | 36,038,899 | 36,758,919 | +2.0% | same |
| cold-scrub-gated-first | - | 42,271,868 | 42,983,982 | +1.7% | same |
| cold-scrub-hand | - | 224,786,489 | 239,712,357 | +6.6% | slower |
| cold-scrub-hand-first | - | 224,666,754 | 239,634,089 | +6.7% | slower |
| field-path | - | 9,668 | 8,193 | -15.3% | faster |
| fields-clean | - | 38,858 | 36,405 | -6.3% | faster |
| fields-clone | - | 663.0 | 686.0 | +3.5% | slower |
| fields-secret | - | 55,684 | 53,002 | -4.8% | faster |
| json1k-clean | - | 100,282 | 108,656 | +8.4% | slower |
| json200-clean | - | 24,630 | 25,486 | +3.5% | slower |
| json200-secret | - | 38,940 | 38,915 | -0.1% | same |
| logfp-numbers | - | 175,035 | 134,324 | -23.3% | faster |
| net-clean-none-cold | - | 77,086 | 67,933 | -11.9% | faster |
| net-clean-none-warm | - | 40,733 | 29,066 | -28.6% | faster |
| net-clean-regex047-cold | - | 83,818 | 74,846 | -10.7% | faster |
| net-clean-regex047-warm | - | 47,292 | 35,799 | -24.3% | faster |
| net-clean-regexmain-cold | - | 83,379 | 74,593 | -10.5% | faster |
| net-clean-regexmain-warm | - | 46,940 | 35,405 | -24.6% | faster |
| net-json-none-cold | - | 68,244 | 61,106 | -10.5% | faster |
| net-json-none-warm | - | 31,871 | 23,769 | -25.4% | faster |
| net-json-regex047-cold | - | 106,869 | 100,987 | -5.5% | faster |
| net-json-regex047-warm | - | 70,186 | 60,986 | -13.1% | faster |
| net-json-regexmain-cold | - | 110,921 | 103,792 | -6.4% | faster |
| net-json-regexmain-warm | - | 74,035 | 64,847 | -12.4% | faster |
| net-use-none-cold | - | 83,865 | 76,982 | -8.2% | faster |
| net-use-none-warm | - | 47,916 | 38,043 | -20.6% | faster |
| net-use-regex047-cold | - | 111,160 | 101,556 | -8.6% | faster |
| net-use-regex047-warm | - | 74,581 | 61,985 | -16.9% | faster |
| net-use-regexmain-cold | - | 122,584 | 112,446 | -8.3% | faster |
| net-use-regexmain-warm | - | 86,141 | 73,644 | -14.5% | faster |
| net-user-none-cold | - | 63,312 | 66,499 | +5.0% | slower |
| net-user-none-warm | - | 26,705 | 27,217 | +1.9% | same |
| net-user-regex047-cold | - | 81,988 | 86,502 | +5.5% | slower |
| net-user-regex047-warm | - | 45,415 | 46,887 | +3.2% | slower |
| net-user-regexmain-cold | - | 83,341 | 87,510 | +5.0% | slower |
| net-user-regexmain-warm | - | 46,529 | 47,954 | +3.1% | slower |
| text-keyword | - | 42,707 | 43,182 | +1.1% | same |
| text-keyword-dense | - | 180,396 | 175,318 | -2.8% | faster |
| text-many-tokens | - | 646,445 | 663,012 | +2.6% | slower |
| text-plain | - | 25,197 | 25,569 | +1.5% | same |
| text-typographic | - | 95,025 | 76,466 | -19.5% | faster |
| text-typographic-raw | - | 48,461 | 37,634 | -22.3% | faster |
| text-url | - | 40,567 | 45,421 | +12.0% | slower |
| text-url-password | - | 41,081 | 42,467 | +3.4% | slower |
| text-url-user | - | 69,393 | 65,308 | -5.9% | faster |
| text-winpath | - | 50,573 | 28,983 | -42.7% | faster |

## instr_set

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cold-set-986 | - | 5,716,464 | 5,180,796 | -9.4% | faster |
| cold-set-986-first | - | 5,720,478 | 5,181,564 | -9.4% | faster |
| cold-set-986-hand | - | 573,928 | 574,517 | +0.1% | same |
| cold-set-986-hand-first | - | 573,972 | 574,520 | +0.1% | same |
| cold-set-986-hand-text | - | 1,186,824 | 1,187,297 | +0.0% | same |
| cold-set-986-hand-text-first | - | 1,186,802 | 1,187,363 | +0.0% | same |
| eq/hand | - | 873.0 | 873.0 | +0.0% | same |
| eq/lowered | - | 682.0 | 579.0 | -15.1% | faster |
| eq1/hand/ecs_last | - | 16,448 | 16,448 | +0.0% | same |
| eq1/hand/escaped_last | - | 1,216 | 1,216 | +0.0% | same |
| eq1/hand/hit_first | - | 873.0 | 873.0 | +0.0% | same |
| eq1/hand/hit_last | - | 851.0 | 851.0 | +0.0% | same |
| eq1/hand/miss | - | 880.0 | 880.0 | +0.0% | same |
| eq1/hand/swapped_first | - | 1,431 | 1,443 | +0.8% | same |
| eq1/hand/swapped_last | - | 1,285 | 1,285 | +0.0% | same |
| eq1/hand/swapped_miss | - | 1,205 | 1,205 | +0.0% | same |
| eq1/hand/wide_last | - | 3,702 | 3,702 | +0.0% | same |
| eq1/lowered/ecs_last | - | 12,464 | 12,005 | -3.7% | faster |
| eq1/lowered/escaped_last | - | 1,046 | 984.0 | -5.9% | faster |
| eq1/lowered/hit_first | - | 682.0 | 579.0 | -15.1% | faster |
| eq1/lowered/hit_last | - | 633.0 | 580.0 | -8.4% | faster |
| eq1/lowered/miss | - | 722.0 | 604.0 | -16.3% | faster |
| eq1/lowered/swapped_first | - | 1,010 | 892.0 | -11.7% | faster |
| eq1/lowered/swapped_last | - | 923.0 | 860.0 | -6.8% | faster |
| eq1/lowered/swapped_miss | - | 1,062 | 947.0 | -10.8% | faster |
| eq1/lowered/wide_last | - | 2,894 | 2,753 | -4.9% | faster |
| first/absent | - | 753.0 | 897.1 | +19.1% | slower |
| first/ecs_fault | - | 30,532 | 31,317 | +2.6% | slower |
| first/ecs_last | - | 17,290 | 15,985 | -7.6% | faster |
| first/escaped_last | - | 2,648 | 2,360 | -10.9% | faster |
| first/hit_first | - | 1,954 | 1,658 | -15.2% | faster |
| first/hit_last | - | 2,231 | 1,925 | -13.7% | faster |
| first/miss | - | 2,179 | 1,884 | -13.6% | faster |
| first/swapped_first | - | 2,182 | 1,869 | -14.3% | faster |
| first/swapped_last | - | 2,078 | 1,795 | -13.6% | faster |
| first/swapped_miss | - | 2,124 | 1,876 | -11.7% | faster |
| first/wide_last | - | 5,160 | 4,694 | -9.0% | faster |
| first/wide_split | - | 4,656 | 4,283 | -8.0% | faster |
| first5/third | - | 2,929 | 2,501 | -14.6% | faster |
| hand/absent | - | 8,986 | 8,986 | +0.0% | same |
| hand/ecs_fault | - | 43,600 | 43,586 | -0.0% | same |
| hand/ecs_last | - | 34,158 | 34,176 | +0.1% | same |
| hand/escaped_last | - | 3,443 | 3,390 | -1.5% | same |
| hand/hit_first | - | 2,570 | 2,578 | +0.3% | same |
| hand/hit_last | - | 2,768 | 2,726 | -1.5% | same |
| hand/miss | - | 2,672 | 2,627 | -1.7% | same |
| hand/swapped_first | - | 2,544 | 2,570 | +1.0% | same |
| hand/swapped_last | - | 2,338 | 2,346 | +0.3% | same |
| hand/swapped_miss | - | 2,222 | 2,271 | +2.2% | slower |
| hand/wide_last | - | 8,563 | 8,577 | +0.2% | same |
| hand/wide_split | - | 5,081 | 5,023 | -1.1% | same |
| has/hand | - | 811.0 | 811.0 | +0.0% | same |
| has/lowered | - | 619.0 | 511.0 | -17.4% | faster |
| host/hand | - | 883.0 | 891.0 | +0.9% | same |
| host/lowered | - | 855.0 | 736.0 | -13.9% | faster |
| in/hand | - | 868.0 | 868.0 | +0.0% | same |
| in/lowered | - | 768.0 | 635.0 | -17.3% | faster |
| many/absent | - | 4,084 | 4,084 | +0.0% | same |
| many/ecs_fault | - | 26,482 | 26,489 | +0.0% | same |
| many/ecs_last | - | 23,814 | 23,818 | +0.0% | same |
| many/escaped_last | - | 3,756 | 3,727 | -0.8% | same |
| many/hit_first | - | 3,059 | 3,049 | -0.3% | same |
| many/hit_last | - | 3,254 | 3,298 | +1.3% | same |
| many/miss | - | 3,112 | 3,100 | -0.4% | same |
| many/swapped_first | - | 3,241 | 3,249 | +0.2% | same |
| many/swapped_last | - | 3,158 | 3,109 | -1.6% | same |
| many/swapped_miss | - | 3,040 | 3,040 | +0.0% | same |
| many/wide_last | - | 7,289 | 7,261 | -0.4% | same |
| many/wide_split | - | 6,536 | 6,534 | -0.0% | same |
| ne/hand | - | 865.0 | 865.0 | +0.0% | same |
| ne/lowered | - | 712.0 | 601.0 | -15.6% | faster |
| num/hand | - | 1,399 | 1,399 | +0.0% | same |
| num/lowered | - | 1,312 | 1,253 | -4.5% | faster |
| root/hand | - | 1,270 | 1,278 | +0.6% | same |
| root/lowered | - | 1,012 | 965.0 | -4.6% | faster |
| rows/absent | - | 408,298 | 414,214 | +1.4% | same |
| rows/ecs_fault | - | 22,297,406 | 21,734,330 | -2.5% | faster |
| rows/ecs_last | - | 12,336,951 | 11,874,955 | -3.7% | faster |
| rows/escaped_last | - | 1,082,792 | 1,011,809 | -6.6% | faster |
| rows/hit_first | - | 706.0 | 603.0 | -14.6% | faster |
| rows/hit_last | - | 689,269 | 626,753 | -9.1% | faster |
| rows/miss | - | 753,747 | 644,248 | -14.5% | faster |
| rows/swapped_first | - | 1,034 | 916.0 | -11.4% | faster |
| rows/swapped_last | - | 862,847 | 793,096 | -8.1% | faster |
| rows/swapped_miss | - | 974,043 | 866,681 | -11.0% | faster |
| rows/wide_last | - | 2,945,459 | 2,797,006 | -5.0% | faster |
| rows/wide_split | - | 2,755,360 | 2,616,746 | -5.0% | faster |
| rows5/third | - | 1,821 | 1,735 | -4.7% | faster |
| set/absent | - | 752.0 | 881.1 | +17.2% | slower |
| set/ecs_fault | - | 30,525 | 31,300 | +2.5% | slower |
| set/ecs_last | - | 17,344 | 16,063 | -7.4% | faster |
| set/escaped_last | - | 2,728 | 2,445 | -10.4% | faster |
| set/hit_first | - | 2,255 | 1,938 | -14.1% | faster |
| set/hit_last | - | 2,313 | 1,999 | -13.6% | faster |
| set/miss | - | 2,268 | 1,920 | -15.4% | faster |
| set/swapped_first | - | 2,241 | 1,947 | -13.1% | faster |
| set/swapped_last | - | 2,204 | 1,868 | -15.3% | faster |
| set/swapped_miss | - | 2,225 | 1,963 | -11.8% | faster |
| set/wide_last | - | 5,284 | 4,745 | -10.2% | faster |
| set/wide_split | - | 4,756 | 4,372 | -8.1% | faster |
| set5/third | - | 3,079 | 2,644 | -14.1% | faster |
| starts/hand | - | 872.0 | 872.0 | +0.0% | same |
| starts/lowered | - | 748.0 | 637.0 | -14.8% | faster |
| turn/absent | - | 4,418,696 | 4,418,700 | +0.0% | same |
| turn/ecs_fault | - | 21,272,263 | 21,270,342 | -0.0% | same |
| turn/ecs_last | - | 16,320,520 | 16,323,561 | +0.0% | same |
| turn/escaped_last | - | 1,260,110 | 1,260,108 | -0.0% | same |
| turn/hit_first | - | 916.0 | 916.0 | +0.0% | same |
| turn/hit_last | - | 910,632 | 910,648 | +0.0% | same |
| turn/miss | - | 919,242 | 919,242 | -0.0% | same |
| turn/swapped_first | - | 1,474 | 1,492 | +1.2% | same |
| turn/swapped_last | - | 1,165,138 | 1,166,202 | +0.1% | same |
| turn/swapped_miss | - | 1,090,362 | 1,090,362 | +0.0% | same |
| turn/wide_last | - | 3,738,838 | 3,738,844 | +0.0% | same |
| turn/wide_split | - | 3,416,529 | 3,417,636 | +0.0% | same |

## instr_strmatch

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| build-pcre-kv | - | 1,126,706 | 660,608 | -41.4% | faster, loses to build-pcre-kv-regex by 93.4% |
| build-pcre-kv-regex | - | 341,622 | 341,514 | -0.0% | same |
| build-pcre-list | - | 2,029,879 | 538,296 | -73.5% | faster |
| build-pcre-list-regex | - | 875,750 | 875,614 | -0.0% | same |
| build-set-17 | - | 634,905 | 56,038 | -91.2% | faster |
| build-set-17-ac | - | 478,726 | 478,886 | +0.0% | same |
| build-set-17-ac-lf | - | 501,822 | 501,932 | +0.0% | same |
| build-set-17-regex | - | 766,627 | 766,581 | -0.0% | same |
| build-set-256 | - | 3,403,380 | 1,513,490 | -55.5% | faster |
| build-set-256-ac | - | 1,565,426 | 1,571,000 | +0.4% | same |
| build-set-256-ac-lf | - | 1,521,443 | 1,524,908 | +0.2% | same |
| build-set-256-parse | - | 1,842,523 | 1,844,244 | +0.1% | same |
| build-set-256-regex | - | 4,916,635 | 4,914,489 | -0.0% | same |
| build-set-32 | - | 1,159,455 | 105,197 | -90.9% | faster |
| build-set-32-ac | - | 880,126 | 880,945 | +0.1% | same |
| build-set-32-ac-lf | - | 911,218 | 911,771 | +0.1% | same |
| build-set-32-regex | - | 1,265,614 | 1,264,470 | -0.1% | same |
| build-set-64 | - | 2,185,645 | 159,516 | -92.7% | faster |
| build-set-64-ac | - | 1,721,466 | 1,722,655 | +0.1% | same |
| build-set-64-ac-lf | - | 1,705,305 | 1,706,971 | +0.1% | same |
| build-set-64-regex | - | 2,205,025 | 2,204,833 | -0.0% | same |
| build-sshd-17 | - | 620,130 | 55,761 | -91.0% | faster |
| build-sshd-32 | - | 1,036,855 | 102,630 | -90.1% | faster |
| build-sshd-64 | - | 2,289,149 | 158,807 | -93.1% | faster |
| build-walker-17 | - | 451,378 | 451,754 | +0.1% | same |
| build-walker-32 | - | 729,015 | 729,834 | +0.1% | same |
| build-walker-64 | - | 1,706,090 | 1,708,781 | +0.2% | same |
| captures-iter-regex-tier | - | 23,338 | 23,342 | +0.0% | same |
| captures-iter-regex-tier-regex | - | 23,679 | 23,679 | +0.0% | same |
| captures-regex-tier | - | 2,348 | 2,351 | +0.1% | same |
| captures-regex-tier-regex | - | 2,369 | 2,369 | +0.0% | same |
| cold-early-32 | - | 1,037,479 | 103,097 | -90.1% | faster |
| cold-early-32-ac | - | 768,037 | 768,362 | +0.0% | same |
| cold-early-32-ac-lf | - | 802,696 | 803,188 | +0.1% | same |
| cold-early-32-regex | - | 1,243,460 | 1,244,159 | +0.1% | same |
| cold-early-64 | - | 2,289,405 | 159,242 | -93.0% | faster |
| cold-early-64-ac | - | 1,829,193 | 1,830,443 | +0.1% | same |
| cold-early-64-ac-lf | - | 1,800,897 | 1,802,208 | +0.1% | same |
| cold-early-64-regex | - | 2,279,109 | 2,280,391 | +0.1% | same |
| cold-hit-17 | - | 759,022 | 177,482 | -76.6% | faster |
| cold-hit-17-16k | - | 1,175,176 | 541,002 | -54.0% | faster |
| cold-hit-17-16k-ac | - | 900,501 | 901,229 | +0.1% | same |
| cold-hit-17-16k-ac-lf | - | 1,041,435 | 1,041,834 | +0.0% | same |
| cold-hit-17-16k-regex | - | 1,872,611 | 1,872,224 | -0.0% | same |
| cold-hit-17-256k | - | 9,492,698 | 7,303,616 | -23.1% | faster |
| cold-hit-17-256k-ac | - | 7,400,012 | 7,400,029 | +0.0% | same |
| cold-hit-17-256k-ac-lf | - | 9,339,029 | 9,339,606 | +0.0% | same |
| cold-hit-17-256k-regex | - | 14,642,071 | 14,642,209 | +0.0% | same |
| cold-hit-17-64k | - | 2,839,077 | 2,014,519 | -29.0% | faster |
| cold-hit-17-64k-ac | - | 2,200,723 | 2,201,918 | +0.1% | same |
| cold-hit-17-64k-ac-lf | - | 2,701,347 | 2,702,025 | +0.0% | same |
| cold-hit-17-64k-regex | - | 4,426,984 | 4,427,165 | +0.0% | same |
| cold-hit-17-ac | - | 576,140 | 576,571 | +0.1% | same |
| cold-hit-17-ac-lf | - | 626,776 | 627,089 | +0.0% | same |
| cold-hit-17-regex | - | 1,233,778 | 1,233,843 | +0.0% | same |
| cold-hit-32 | - | 1,270,250 | 317,514 | -75.0% | faster |
| cold-hit-32-16k | - | 1,969,699 | 966,842 | -50.9% | faster |
| cold-hit-32-16k-ac | - | 1,244,932 | 1,245,169 | +0.0% | same |
| cold-hit-32-16k-ac-lf | - | 1,734,153 | 1,735,061 | +0.1% | same |
| cold-hit-32-16k-regex | - | 2,933,770 | 2,934,078 | +0.0% | same |
| cold-hit-32-256k | - | 15,974,770 | 6,029,968 | -62.3% | faster |
| cold-hit-32-256k-ac | - | 8,406,667 | 8,405,755 | -0.0% | same |
| cold-hit-32-256k-ac-lf | - | 15,716,050 | 15,716,589 | +0.0% | same |
| cold-hit-32-256k-regex | - | 22,491,388 | 22,491,003 | -0.0% | same |
| cold-hit-32-64k | - | 4,769,069 | 2,217,295 | -53.5% | faster |
| cold-hit-32-64k-ac | - | 2,677,057 | 2,676,724 | -0.0% | same |
| cold-hit-32-64k-ac-lf | - | 4,530,169 | 4,530,636 | +0.0% | same |
| cold-hit-32-64k-regex | - | 6,845,808 | 6,844,462 | -0.0% | same |
| cold-hit-32-ac | - | 887,142 | 887,482 | +0.0% | same |
| cold-hit-32-ac-lf | - | 1,035,398 | 1,035,624 | +0.0% | same |
| cold-hit-32-regex | - | 1,956,062 | 1,956,564 | +0.0% | same |
| cold-hit-64 | - | 2,595,538 | 447,671 | -82.8% | faster |
| cold-hit-64-16k | - | 3,514,769 | 1,320,690 | -62.4% | faster |
| cold-hit-64-16k-ac | - | 2,321,306 | 2,322,456 | +0.0% | same |
| cold-hit-64-16k-ac-lf | - | 3,025,507 | 3,026,713 | +0.0% | same |
| cold-hit-64-16k-regex | - | 4,467,521 | 4,466,576 | -0.0% | same |
| cold-hit-64-256k | - | 21,915,584 | 7,295,204 | -66.7% | faster |
| cold-hit-64-256k-ac | - | 9,701,068 | 9,702,312 | +0.0% | same |
| cold-hit-64-256k-ac-lf | - | 21,398,657 | 21,399,811 | +0.0% | same |
| cold-hit-64-256k-regex | - | 29,929,818 | 29,930,781 | +0.0% | same |
| cold-hit-64-64k | - | 7,195,698 | 3,402,849 | -52.7% | faster |
| cold-hit-64-64k-ac | - | 3,796,839 | 3,798,046 | +0.0% | same |
| cold-hit-64-64k-ac-lf | - | 6,700,145 | 6,701,290 | +0.0% | same |
| cold-hit-64-64k-regex | - | 9,559,493 | 9,559,393 | -0.0% | same |
| cold-hit-64-ac | - | 1,952,197 | 1,953,373 | +0.1% | same |
| cold-hit-64-ac-lf | - | 2,106,800 | 2,108,081 | +0.1% | same |
| cold-hit-64-regex | - | 3,193,543 | 3,195,207 | +0.1% | same |
| cold-line-17 | - | 620,586 | 56,029 | -91.0% | faster |
| cold-line-17-ac | - | 468,308 | 468,649 | +0.1% | same |
| cold-line-17-ac-first | - | 468,290 | 468,630 | +0.1% | same |
| cold-line-17-ac-lf | - | 489,905 | 490,038 | +0.0% | same |
| cold-line-17-ac-lf-first | - | 489,838 | 490,175 | +0.1% | same |
| cold-line-17-first | - | 620,482 | 55,951 | -91.0% | faster |
| cold-line-17-regex | - | 808,298 | 807,565 | -0.1% | same |
| cold-line-17-regex-first | - | 807,547 | 807,620 | +0.0% | same |
| cold-line-256 | - | 3,403,132 | 1,517,960 | -55.4% | faster |
| cold-line-256-ac | - | 1,566,341 | 1,570,437 | +0.3% | same |
| cold-line-256-ac-first | - | 1,566,361 | 1,570,437 | +0.3% | same |
| cold-line-256-ac-lf | - | 1,522,032 | 1,525,277 | +0.2% | same |
| cold-line-256-ac-lf-first | - | 1,521,434 | 1,525,504 | +0.3% | same |
| cold-line-256-first | - | 3,404,189 | 1,513,024 | -55.6% | faster |
| cold-line-256-regex | - | 4,966,793 | 4,966,564 | -0.0% | same |
| cold-line-256-regex-first | - | 4,966,066 | 4,966,644 | +0.0% | same |
| cold-line-32 | - | 1,037,036 | 103,842 | -90.0% | faster |
| cold-line-32-ac | - | 768,022 | 768,594 | +0.1% | same |
| cold-line-32-ac-first | - | 768,026 | 768,606 | +0.1% | same |
| cold-line-32-ac-lf | - | 802,200 | 802,592 | +0.0% | same |
| cold-line-32-ac-lf-first | - | 802,565 | 803,122 | +0.1% | same |
| cold-line-32-first | - | 1,037,295 | 103,314 | -90.0% | faster |
| cold-line-32-regex | - | 1,244,082 | 1,242,795 | -0.1% | same |
| cold-line-32-regex-first | - | 1,244,174 | 1,244,080 | -0.0% | same |
| cold-line-64 | - | 2,289,253 | 158,770 | -93.1% | faster |
| cold-line-64-ac | - | 1,829,186 | 1,830,394 | +0.1% | same |
| cold-line-64-ac-first | - | 1,829,206 | 1,830,410 | +0.1% | same |
| cold-line-64-ac-lf | - | 1,801,467 | 1,802,606 | +0.1% | same |
| cold-line-64-ac-lf-first | - | 1,801,337 | 1,802,540 | +0.1% | same |
| cold-line-64-first | - | 2,289,037 | 158,786 | -93.1% | faster |
| cold-line-64-regex | - | 2,278,856 | 2,276,283 | -0.1% | same |
| cold-line-64-regex-first | - | 2,277,604 | 2,277,905 | +0.0% | same |
| cold-pcre-kv | - | 1,257,470 | 763,245 | -39.3% | faster, loses to cold-pcre-kv-regex by 72.5% |
| cold-pcre-kv-first | - | 1,257,004 | 763,069 | -39.3% | faster |
| cold-pcre-kv-regex | - | 442,452 | 442,508 | +0.0% | same |
| cold-pcre-kv-regex-first | - | 442,906 | 442,666 | -0.1% | same |
| cold-pcre-list | - | 2,076,094 | 574,646 | -72.3% | faster |
| cold-pcre-list-first | - | 2,075,113 | 574,887 | -72.3% | faster |
| cold-pcre-list-regex | - | 879,286 | 879,497 | +0.0% | same |
| cold-pcre-list-regex-first | - | 879,576 | 879,616 | +0.0% | same |
| cold-set-17 | - | 1,319,473 | 454,805 | -65.5% | faster |
| cold-set-17-ac | - | 4,363,082 | 4,363,535 | +0.0% | same |
| cold-set-17-ac-lf | - | 1,185,982 | 1,186,122 | +0.0% | same |
| cold-set-17-regex | - | 1,482,734 | 1,482,854 | +0.0% | same |
| cold-set-32 | - | 3,787,878 | 1,526,021 | -59.7% | faster |
| cold-set-32-ac | - | 4,764,706 | 4,765,361 | +0.0% | same |
| cold-set-32-ac-lf | - | 3,535,630 | 3,536,207 | +0.0% | same |
| cold-set-32-regex | - | 3,837,392 | 3,836,810 | -0.0% | same |
| cold-set-64 | - | 7,079,453 | 2,684,098 | -62.1% | faster |
| cold-set-64-ac | - | 5,605,166 | 5,607,389 | +0.0% | same |
| cold-set-64-ac-lf | - | 6,600,152 | 6,601,406 | +0.0% | same |
| cold-set-64-regex | - | 10,337,599 | 10,338,206 | +0.0% | same |
| find-ascii-ci-password | - | 488.0 | 358.0 | -26.6% | faster |
| find-ascii-ci-password-regex | - | 1,316 | 1,316 | +0.0% | same |
| find-ascii-ci-secret | - | 825.0 | 346.0 | -58.1% | faster |
| find-ascii-ci-secret-regex | - | 489.0 | 489.0 | +0.0% | same |
| find-ascii-ci-set | - | 1,016 | 346.0 | -65.9% | faster |
| find-ascii-ci-set-regex | - | 389.0 | 389.0 | +0.0% | same |
| find-ci-password | - | 1,293 | 1,302 | +0.7% | same |
| find-ci-password-regex | - | 1,316 | 1,316 | +0.0% | same |
| find-ci-secret | - | 470.0 | 479.0 | +1.9% | same |
| find-ci-secret-regex | - | 489.0 | 489.0 | +0.0% | same |
| find-iter | - | 577.0 | 581.0 | +0.7% | same |
| find-iter-ci-set-2-miss | - | 31,133 | 4,738 | -84.8% | faster, loses to find-iter-ci-set-2-miss-regex by 0.1% |
| find-iter-ci-set-2-miss-regex | - | 4,732 | 4,732 | +0.0% | same |
| find-iter-ci-set-8-hit | - | 109,564 | 101,396 | -7.5% | faster |
| find-iter-ci-set-8-hit-regex | - | 425,205 | 425,205 | +0.0% | same |
| find-iter-ci-set-8-miss | - | 73,108 | 6,106 | -91.6% | faster |
| find-iter-ci-set-8-miss-regex | - | 44,614 | 44,614 | +0.0% | same |
| find-iter-ci-set-and-or | - | 75,964 | 6,782 | -91.1% | faster |
| find-iter-ci-set-and-or-regex | - | 20,978 | 20,978 | +0.0% | same |
| find-iter-literal-dense | - | 1,216 | 1,215 | -0.1% | same |
| find-iter-literal-dense-regex | - | 2,395 | 2,395 | +0.0% | same |
| find-iter-long | - | 1,774 | 1,778 | +0.2% | same |
| find-iter-long-regex | - | 5,941 | 5,941 | +0.0% | same |
| find-iter-merged-32-given | - | 41,319 | 10,973 | -73.4% | faster |
| find-iter-merged-32-given-regex | - | 40,032 | 40,032 | +0.0% | same |
| find-iter-merged-32-sorted | - | 29,169 | 10,973 | -62.4% | faster |
| find-iter-merged-32-sorted-regex | - | 34,828 | 34,828 | +0.0% | same |
| find-iter-merged-64-given | - | 82,036 | 19,266 | -76.5% | faster |
| find-iter-merged-64-given-regex | - | 127,427 | 127,427 | -0.0% | same |
| find-iter-merged-64-sorted | - | 80,095 | 19,266 | -75.9% | faster |
| find-iter-merged-64-sorted-regex | - | 107,791 | 107,791 | +0.0% | same |
| find-iter-regex | - | 1,454 | 1,454 | +0.0% | same |
| find-iter-regex-tier | - | 23,356 | 23,359 | +0.0% | same |
| find-iter-regex-tier-regex | - | 23,548 | 23,548 | +0.0% | same |
| find-iter-set-12-hit | - | 108,048 | 75,005 | -30.6% | faster |
| find-iter-set-12-hit-ac | - | 102,571 | 102,571 | +0.0% | same |
| find-iter-set-12-hit-ac-lf | - | 107,646 | 107,646 | +0.0% | same |
| find-iter-set-12-hit-lines | - | 123,121 | 87,678 | -28.8% | faster |
| find-iter-set-12-hit-lines-ac | - | 99,223 | 99,223 | +0.0% | same |
| find-iter-set-12-hit-lines-ac-lf | - | 111,641 | 111,641 | +0.0% | same |
| find-iter-set-12-hit-lines-regex | - | 188,102 | 188,102 | +0.0% | same |
| find-iter-set-12-hit-regex | - | 173,161 | 173,161 | +0.0% | same |
| find-iter-set-17-hit | - | 139,000 | 92,032 | -33.8% | faster |
| find-iter-set-17-hit-ac | - | 108,451 | 108,451 | +0.0% | same |
| find-iter-set-17-hit-ac-lf | - | 138,556 | 138,556 | -0.0% | same |
| find-iter-set-17-hit-lines | - | 153,033 | 88,343 | -42.3% | faster |
| find-iter-set-17-hit-lines-ac | - | 104,131 | 104,131 | +0.0% | same |
| find-iter-set-17-hit-lines-ac-lf | - | 140,545 | 140,545 | -0.0% | same |
| find-iter-set-17-hit-lines-proto-walk | - | 67,432 | 67,432 | -0.0% | same |
| find-iter-set-17-hit-lines-regex | - | 226,869 | 226,869 | -0.0% | same |
| find-iter-set-17-hit-proto-walk | - | 66,968 | 66,968 | +0.0% | same |
| find-iter-set-17-hit-regex | - | 213,180 | 213,180 | -0.0% | same |
| find-iter-set-17-hit-reversed | - | 142,573 | 92,032 | -35.4% | faster |
| find-iter-set-17-hit-reversed-regex | - | 216,768 | 216,768 | +0.0% | same |
| find-iter-set-17-hit-shuffle1 | - | 137,403 | 92,032 | -33.0% | faster |
| find-iter-set-17-hit-shuffle1-regex | - | 211,595 | 211,595 | -0.0% | same |
| find-iter-set-17-hit-shuffle2 | - | 131,013 | 92,032 | -29.8% | faster |
| find-iter-set-17-hit-shuffle2-regex | - | 205,198 | 205,198 | -0.0% | same |
| find-iter-set-17-hit-shuffle3 | - | 135,560 | 92,032 | -32.1% | faster |
| find-iter-set-17-hit-shuffle3-regex | - | 209,733 | 209,733 | +0.0% | same |
| find-iter-set-17-hit-sorted | - | 140,800 | 92,032 | -34.6% | faster |
| find-iter-set-17-hit-sorted-regex | - | 214,979 | 214,979 | +0.0% | same |
| find-iter-set-17-miss | - | 11,060 | 7,761 | -29.8% | faster |
| find-iter-set-17-miss-ac | - | 60,851 | 60,851 | +0.0% | same |
| find-iter-set-17-miss-ac-lf | - | 10,956 | 10,956 | +0.0% | same |
| find-iter-set-17-miss-fwline | - | 2,705 | 1,867 | -31.0% | faster |
| find-iter-set-17-miss-fwline-regex | - | 3,960 | 3,960 | +0.0% | same |
| find-iter-set-17-miss-nginx | - | 11,321 | 8,434 | -25.5% | faster |
| find-iter-set-17-miss-nginx-for | - | 11,101 | 10,254 | -7.6% | faster |
| find-iter-set-17-miss-nginx-for-regex | - | 23,873 | 23,873 | +0.0% | same |
| find-iter-set-17-miss-nginx-regex | - | 16,428 | 16,428 | +0.0% | same |
| find-iter-set-17-miss-regex | - | 11,066 | 11,066 | +0.0% | same |
| find-iter-set-17-miss-reversed | - | 11,060 | 7,761 | -29.8% | faster |
| find-iter-set-17-miss-reversed-regex | - | 11,066 | 11,066 | +0.0% | same |
| find-iter-set-17-miss-shuffle1 | - | 9,078 | 7,761 | -14.5% | faster |
| find-iter-set-17-miss-shuffle1-regex | - | 9,084 | 9,084 | +0.0% | same |
| find-iter-set-17-miss-shuffle2 | - | 17,675 | 7,761 | -56.1% | faster |
| find-iter-set-17-miss-shuffle2-regex | - | 17,691 | 17,691 | +0.0% | same |
| find-iter-set-17-miss-shuffle3 | - | 12,995 | 7,761 | -40.3% | faster |
| find-iter-set-17-miss-shuffle3-regex | - | 13,016 | 13,016 | +0.0% | same |
| find-iter-set-17-miss-sorted | - | 8,429 | 7,761 | -7.9% | faster |
| find-iter-set-17-miss-sorted-regex | - | 8,432 | 8,432 | +0.0% | same |
| find-iter-set-32-2byte | - | 94,604 | 58,053 | -38.6% | faster |
| find-iter-set-32-2byte-regex | - | 94,503 | 94,503 | +0.0% | same |
| find-iter-set-32-clustered | - | 114,910 | 60,378 | -47.5% | faster |
| find-iter-set-32-clustered-ac | - | 82,411 | 82,411 | -0.0% | same |
| find-iter-set-32-clustered-ac-lf | - | 114,652 | 114,652 | -0.0% | same |
| find-iter-set-32-clustered-lines | - | 136,813 | 74,254 | -45.7% | faster |
| find-iter-set-32-clustered-lines-ac | - | 82,375 | 82,375 | +0.0% | same |
| find-iter-set-32-clustered-lines-ac-lf | - | 128,789 | 128,789 | -0.0% | same |
| find-iter-set-32-clustered-lines-regex | - | 169,997 | 169,997 | +0.0% | same |
| find-iter-set-32-clustered-regex | - | 148,267 | 148,267 | +0.0% | same |
| find-iter-set-32-hit | - | 233,460 | 79,827 | -65.8% | faster |
| find-iter-set-32-hit-256k | - | 2,200,862 | 638,161 | -71.0% | faster |
| find-iter-set-32-hit-256k-ac | - | 3,990,963 | 3,990,967 | +0.0% | same |
| find-iter-set-32-hit-256k-ac-lf | - | 2,200,339 | 2,200,338 | -0.0% | same |
| find-iter-set-32-hit-256k-regex | - | 2,423,706 | 2,423,707 | +0.0% | same |
| find-iter-set-32-hit-ac | - | 119,511 | 119,511 | +0.0% | same |
| find-iter-set-32-hit-ac-lf | - | 232,937 | 232,937 | -0.0% | same |
| find-iter-set-32-hit-for | - | 229,290 | 127,540 | -44.4% | faster |
| find-iter-set-32-hit-for-regex | - | 469,020 | 469,020 | +0.0% | same |
| find-iter-set-32-hit-lines | - | 240,485 | 94,584 | -60.7% | faster |
| find-iter-set-32-hit-lines-ac | - | 113,332 | 113,332 | -0.0% | same |
| find-iter-set-32-hit-lines-ac-lf | - | 226,101 | 226,101 | +0.0% | same |
| find-iter-set-32-hit-lines-proto-walk | - | 70,624 | 70,624 | +0.0% | same |
| find-iter-set-32-hit-lines-regex | - | 331,440 | 331,440 | -0.0% | same |
| find-iter-set-32-hit-proto-walk | - | 70,286 | 70,286 | +0.0% | same |
| find-iter-set-32-hit-regex | - | 325,965 | 325,965 | +0.0% | same |
| find-iter-set-32-hit-reversed | - | 231,432 | 79,827 | -65.5% | faster |
| find-iter-set-32-hit-reversed-regex | - | 323,873 | 323,873 | +0.0% | same |
| find-iter-set-32-hit-shuffle1 | - | 242,374 | 79,827 | -67.1% | faster |
| find-iter-set-32-hit-shuffle1-regex | - | 334,710 | 334,710 | +0.0% | same |
| find-iter-set-32-hit-shuffle2 | - | 245,702 | 79,827 | -67.5% | faster |
| find-iter-set-32-hit-shuffle2-regex | - | 338,134 | 338,134 | -0.0% | same |
| find-iter-set-32-hit-shuffle3 | - | 217,771 | 79,827 | -63.3% | faster |
| find-iter-set-32-hit-shuffle3-regex | - | 310,307 | 310,307 | -0.0% | same |
| find-iter-set-32-hit-sorted | - | 233,295 | 79,827 | -65.8% | faster |
| find-iter-set-32-hit-sorted-regex | - | 325,805 | 325,805 | -0.0% | same |
| find-iter-set-32-miss | - | 41,385 | 10,987 | -73.5% | faster |
| find-iter-set-32-miss-ac | - | 60,851 | 60,851 | +0.0% | same |
| find-iter-set-32-miss-ac-lf | - | 41,281 | 41,281 | +0.0% | same |
| find-iter-set-32-miss-fwline | - | 5,407 | 3,120 | -42.3% | faster |
| find-iter-set-32-miss-fwline-regex | - | 6,521 | 6,521 | +0.0% | same |
| find-iter-set-32-miss-lines | - | 64,590 | 24,936 | -61.4% | faster |
| find-iter-set-32-miss-lines-ac | - | 64,357 | 64,357 | -0.0% | same |
| find-iter-set-32-miss-lines-ac-lf | - | 60,262 | 60,262 | +0.0% | same |
| find-iter-set-32-miss-lines-regex | - | 62,446 | 62,446 | +0.0% | same |
| find-iter-set-32-miss-nginx | - | 41,238 | 26,972 | -34.6% | faster |
| find-iter-set-32-miss-nginx-regex | - | 56,914 | 56,914 | +0.0% | same |
| find-iter-set-32-miss-regex | - | 40,032 | 40,032 | +0.0% | same |
| find-iter-set-32-miss-reversed | - | 40,731 | 10,987 | -73.0% | faster |
| find-iter-set-32-miss-reversed-regex | - | 20,664 | 20,664 | +0.0% | same |
| find-iter-set-32-miss-shuffle1 | - | 42,639 | 10,987 | -74.2% | faster |
| find-iter-set-32-miss-shuffle1-regex | - | 28,174 | 28,174 | +0.0% | same |
| find-iter-set-32-miss-shuffle2 | - | 29,889 | 10,987 | -63.2% | faster |
| find-iter-set-32-miss-shuffle2-regex | - | 22,765 | 22,765 | +0.0% | same |
| find-iter-set-32-miss-shuffle3 | - | 44,534 | 10,987 | -75.3% | faster |
| find-iter-set-32-miss-shuffle3-regex | - | 38,822 | 38,822 | +0.0% | same |
| find-iter-set-32-miss-sorted | - | 26,944 | 10,987 | -59.2% | faster |
| find-iter-set-32-miss-sorted-regex | - | 34,828 | 34,828 | +0.0% | same |
| find-iter-set-32-pairs | - | 87,104 | 36,649 | -57.9% | faster |
| find-iter-set-32-pairs-ac | - | 71,071 | 71,071 | +0.0% | same |
| find-iter-set-32-pairs-ac-lf | - | 86,927 | 86,927 | +0.0% | same |
| find-iter-set-32-pairs-lines | - | 111,573 | 50,515 | -54.7% | faster |
| find-iter-set-32-pairs-lines-ac | - | 72,898 | 72,898 | +0.0% | same |
| find-iter-set-32-pairs-lines-ac-lf | - | 105,493 | 105,493 | +0.0% | same |
| find-iter-set-32-pairs-lines-regex | - | 127,239 | 127,239 | -0.0% | same |
| find-iter-set-32-pairs-regex | - | 103,149 | 103,149 | +0.0% | same |
| find-iter-set-32-regex-tier | - | 14,842 | 14,845 | +0.0% | same, loses to find-iter-set-32-regex-tier-regex by 0.5% |
| find-iter-set-32-regex-tier-regex | - | 14,767 | 14,767 | +0.0% | same |
| find-iter-set-32-sparse | - | 69,577 | 33,716 | -51.5% | faster |
| find-iter-set-32-sparse-ac | - | 71,071 | 71,071 | -0.0% | same |
| find-iter-set-32-sparse-ac-lf | - | 69,400 | 69,400 | -0.0% | same |
| find-iter-set-32-sparse-for | - | 68,867 | 39,101 | -43.2% | faster |
| find-iter-set-32-sparse-for-regex | - | 107,029 | 107,029 | +0.0% | same |
| find-iter-set-32-sparse-lines | - | 89,676 | 49,464 | -44.8% | faster |
| find-iter-set-32-sparse-lines-ac | - | 72,880 | 72,880 | +0.0% | same |
| find-iter-set-32-sparse-lines-ac-lf | - | 83,596 | 83,596 | +0.0% | same |
| find-iter-set-32-sparse-lines-regex | - | 104,223 | 104,223 | +0.0% | same |
| find-iter-set-32-sparse-regex | - | 84,863 | 84,863 | +0.0% | same |
| find-iter-set-64-hit | - | 306,545 | 81,606 | -73.4% | faster |
| find-iter-set-64-hit-ac | - | 123,151 | 123,151 | -0.0% | same |
| find-iter-set-64-hit-ac-lf | - | 305,996 | 305,996 | -0.0% | same |
| find-iter-set-64-hit-lines | - | 305,862 | 98,250 | -67.9% | faster |
| find-iter-set-64-hit-lines-ac | - | 116,362 | 116,362 | +0.0% | same |
| find-iter-set-64-hit-lines-ac-lf | - | 290,854 | 290,854 | -0.0% | same |
| find-iter-set-64-hit-lines-proto-walk | - | 71,680 | 71,680 | +0.0% | same |
| find-iter-set-64-hit-lines-regex | - | 420,146 | 420,145 | -0.0% | same |
| find-iter-set-64-hit-proto-walk | - | 71,378 | 71,378 | +0.0% | same |
| find-iter-set-64-hit-regex | - | 424,090 | 424,088 | -0.0% | same |
| find-iter-set-64-hit-reversed | - | 344,504 | 81,606 | -76.3% | faster |
| find-iter-set-64-hit-reversed-regex | - | 448,372 | 448,372 | +0.0% | same |
| find-iter-set-64-hit-shuffle1 | - | 319,964 | 81,606 | -74.5% | faster |
| find-iter-set-64-hit-shuffle1-regex | - | 418,711 | 418,711 | -0.0% | same |
| find-iter-set-64-hit-shuffle2 | - | 336,375 | 81,606 | -75.7% | faster |
| find-iter-set-64-hit-shuffle2-regex | - | 476,420 | 476,420 | -0.0% | same |
| find-iter-set-64-hit-shuffle3 | - | 308,563 | 81,606 | -73.6% | faster |
| find-iter-set-64-hit-shuffle3-regex | - | 424,193 | 424,192 | -0.0% | same |
| find-iter-set-64-hit-sorted | - | 326,058 | 81,606 | -75.0% | faster |
| find-iter-set-64-hit-sorted-regex | - | 425,106 | 425,106 | -0.0% | same |
| find-iter-set-64-miss | - | 77,632 | 19,280 | -75.2% | faster |
| find-iter-set-64-miss-ac | - | 60,851 | 60,851 | +0.0% | same |
| find-iter-set-64-miss-ac-lf | - | 77,528 | 77,528 | -0.0% | same |
| find-iter-set-64-miss-fwline | - | 12,451 | 6,372 | -48.8% | faster |
| find-iter-set-64-miss-fwline-regex | - | 16,936 | 16,936 | +0.0% | same |
| find-iter-set-64-miss-nginx | - | 59,878 | 32,508 | -45.7% | faster |
| find-iter-set-64-miss-nginx-regex | - | 80,129 | 80,129 | +0.0% | same |
| find-iter-set-64-miss-regex | - | 127,427 | 127,427 | -0.0% | same |
| find-iter-set-64-miss-reversed | - | 75,068 | 19,280 | -74.3% | faster |
| find-iter-set-64-miss-reversed-regex | - | 74,794 | 74,794 | +0.0% | same |
| find-iter-set-64-miss-shuffle1 | - | 93,225 | 19,280 | -79.3% | faster |
| find-iter-set-64-miss-shuffle1-regex | - | 87,873 | 87,873 | -0.0% | same |
| find-iter-set-64-miss-shuffle2 | - | 78,574 | 19,280 | -75.5% | faster |
| find-iter-set-64-miss-shuffle2-regex | - | 80,875 | 80,875 | +0.0% | same |
| find-iter-set-64-miss-shuffle3 | - | 86,659 | 19,280 | -77.8% | faster |
| find-iter-set-64-miss-shuffle3-regex | - | 97,064 | 97,064 | +0.0% | same |
| find-iter-set-64-miss-sorted | - | 81,829 | 19,280 | -76.4% | faster |
| find-iter-set-64-miss-sorted-regex | - | 107,791 | 107,791 | +0.0% | same |
| find-iter-set-8-hit | - | 71,700 | 46,656 | -34.9% | faster |
| find-iter-set-8-hit-ac | - | 91,231 | 91,231 | +0.0% | same |
| find-iter-set-8-hit-ac-lf | - | 71,379 | 71,379 | +0.0% | same |
| find-iter-set-8-hit-proto-walk | - | 61,802 | 61,802 | +0.0% | same |
| find-iter-set-8-hit-regex | - | 60,750 | 60,750 | -0.0% | same |
| find-iter-set-80-dominated | - | 147,868 | 81,604 | -44.8% | faster |
| find-iter-set-80-dominated-ac | - | 123,151 | 123,151 | -0.0% | same |
| find-iter-set-80-dominated-ac-lf | - | 147,319 | 147,319 | +0.0% | same |
| find-iter-set-80-dominated-regex | - | 348,873 | 348,873 | +0.0% | same |
| find-regex-tier | - | 1,339 | 1,341 | +0.1% | same |
| find-regex-tier-regex | - | 1,362 | 1,362 | +0.0% | same |
| find-set-17 | - | 482.0 | 311.0 | -35.5% | faster |
| find-set-17-regex | - | 994.0 | 994.0 | +0.0% | same |
| find-set-2byte | - | 1,286 | 244.0 | -81.0% | faster |
| find-set-2byte-regex | - | 282.0 | 282.0 | +0.0% | same |
| find-set-3 | - | 406.0 | 317.0 | -21.9% | faster |
| find-set-3-regex | - | 355.0 | 355.0 | +0.0% | same |
| find-set-accepted | - | 465.0 | 322.0 | -30.8% | faster |
| find-set-accepted-regex | - | 371.0 | 371.0 | +0.0% | same |
| find-set-error | - | 972.0 | 317.0 | -67.4% | faster |
| find-set-error-regex | - | 355.0 | 355.0 | +0.0% | same |
| find-set-lower | - | 923.0 | 317.0 | -65.7% | faster |
| find-set-lower-regex | - | 355.0 | 355.0 | +0.0% | same |
| find-set-prefix | - | 471.0 | 226.0 | -52.0% | faster |
| find-set-prefix-regex | - | 252.0 | 252.0 | +0.0% | same |
| find-set-prefix-rev | - | 471.0 | 317.0 | -32.7% | faster |
| find-set-prefix-rev-regex | - | 355.0 | 355.0 | +0.0% | same |
| is-match | - | 609.0 | 611.0 | +0.3% | same, loses to is-match-regex by 0.2% |
| is-match-regex | - | 610.0 | 610.0 | +0.0% | same |
| is-match-short | - | 37.0 | 37.0 | +0.0% | same |
| is-match-short-regex | - | 38.0 | 38.0 | +0.0% | same |
| next-past-end | - | 11,264 | 11,263 | -0.0% | same |
| next-past-end-regex | - | 164,073 | 164,073 | +0.0% | same |
| probe-kv-m | - | 10,141 | 10,141 | +0.0% | same |
| probe-kv-m-nc | - | 6,999 | 6,999 | +0.0% | same |
| probe-kv-meta-all-caps | - | 28,705 | 28,705 | +0.0% | same |
| probe-kv-meta-all-find | - | 10,184 | 10,184 | +0.0% | same |
| probe-kv-meta-implicit-find | - | 7,042 | 7,042 | +0.0% | same |
| probe-kv-meta-limit36-find | - | 6,864 | 6,864 | +0.0% | same |
| probe-kv-meta-nc-nodfa-find | - | 10,177 | 10,177 | +0.0% | same |
| probe-kv-meta-none-find | - | 116.0 | 116.0 | +0.0% | same |
| probe-kv-nc | - | 6,999 | 6,999 | +0.0% | same |
| replace-all-regex-tier | - | 73,624 | 73,586 | -0.1% | same |
| replace-all-regex-tier-regex | - | 75,270 | 75,270 | -0.0% | same |
| s0-password-long-current | - | 2,628 | 583.0 | -77.8% | faster |
| s0-password-long-rare | - | 491.0 | 500.0 | +1.8% | same |
| s0-password-long-regex | - | 734.0 | 734.0 | +0.0% | same |
| s0-password-long-window | - | 502.0 | 518.0 | +3.2% | slower |
| s0-password-short-current | - | 320.0 | 216.0 | -32.5% | faster |
| s0-password-short-rare | - | 132.0 | 132.0 | +0.0% | same |
| s0-password-short-regex | - | 463.0 | 463.0 | +0.0% | same |
| s0-password-short-window | - | 238.0 | 244.0 | +2.5% | slower |
| s0-password-sshd-current | - | 488.0 | 358.0 | -26.6% | faster |
| s0-password-sshd-rare | - | 267.0 | 267.0 | +0.0% | same |
| s0-password-sshd-regex | - | 1,316 | 1,316 | +0.0% | same |
| s0-password-sshd-window | - | 418.0 | 439.0 | +5.0% | slower |
| s0-secret-long-current | - | 1,254 | 591.0 | -52.9% | faster |
| s0-secret-long-rare | - | 949.0 | 949.0 | +0.0% | same |
| s0-secret-long-regex | - | 734.0 | 734.0 | +0.0% | same |
| s0-secret-long-window | - | 502.0 | 518.0 | +3.2% | slower |
| s0-secret-short-current | - | 418.0 | 317.0 | -24.2% | faster |
| s0-secret-short-rare | - | 189.0 | 189.0 | +0.0% | same |
| s0-secret-short-regex | - | 463.0 | 463.0 | +0.0% | same |
| s0-secret-short-window | - | 238.0 | 244.0 | +2.5% | slower |
| s0-secret-sshd-current | - | 825.0 | 346.0 | -58.1% | faster |
| s0-secret-sshd-rare | - | 461.0 | 461.0 | +0.0% | same |
| s0-secret-sshd-regex | - | 489.0 | 489.0 | +0.0% | same |
| s0-secret-sshd-window | - | 257.0 | 273.0 | +6.2% | slower |
| split | - | 634.0 | 640.0 | +0.9% | same |
| split-long | - | 1,831 | 1,837 | +0.3% | same |
| split-long-regex | - | 7,963 | 7,963 | +0.0% | same |
| split-regex | - | 2,041 | 2,041 | +0.0% | same |
| x-byte-count | - | 275.0 | 297.0 | +8.0% | slower |
| x-byte-count-regex | - | 2,700 | 2,700 | +0.0% | same |
| x-byte-for | - | 767.0 | 773.0 | +0.8% | same |
| x-byte-for-long | - | 2,559 | 2,565 | +0.2% | same |
| x-byte-for-long-regex | - | 7,574 | 7,574 | +0.0% | same |
| x-byte-for-regex | - | 1,792 | 1,792 | +0.0% | same |
| x-byte-split-for | - | 929.0 | 947.0 | +1.9% | same |
| x-byte-split-for-regex | - | 2,061 | 2,061 | +0.0% | same |
| x-captures-fold | - | 68,310 | 68,314 | +0.0% | same, loses to x-captures-fold-regex by 0.6% |
| x-captures-fold-regex | - | 67,932 | 67,932 | +0.0% | same |
| x-empty-captures-count | - | 18,233 | 18,237 | +0.0% | same |
| x-empty-captures-count-regex | - | 18,412 | 18,412 | +0.0% | same |
| x-empty-captures-fold | - | 63,791 | 63,795 | +0.0% | same, loses to x-empty-captures-fold-regex by 2.1% |
| x-empty-captures-fold-regex | - | 62,510 | 62,510 | +0.0% | same |
| x-empty-count | - | 17,566 | 17,548 | -0.1% | same |
| x-empty-count-regex | - | 18,281 | 18,281 | +0.0% | same |
| x-empty-for | - | 26,958 | 26,902 | -0.2% | same |
| x-empty-for-regex | - | 28,300 | 28,300 | +0.0% | same |
| x-find-for | - | 33,308 | 33,256 | -0.2% | same |
| x-find-for-regex | - | 33,756 | 33,756 | +0.0% | same |
| x-floor | - | 12.0 | 12.0 | +0.0% | same |
| x-java-empty-for | - | 25,614 | 25,622 | +0.0% | same |
| x-java-empty-for-regex | - | 26,787 | 26,787 | +0.0% | same |
| x-line-end-class-for | - | 3,737 | 374.0 | -90.0% | faster |
| x-line-end-class-for-regex | - | 3,944 | 3,944 | +0.0% | same |
| x-line-end-class-for-strip | - | 1,073 | 1,073 | +0.0% | same |
| x-line-end-crlf-for | - | 629.0 | 437.0 | -30.5% | faster |
| x-line-end-crlf-for-regex | - | 629.0 | 629.0 | +0.0% | same |
| x-line-end-find | - | 544.0 | 326.0 | -40.1% | faster |
| x-line-end-find-regex | - | 547.0 | 547.0 | +0.0% | same |
| x-line-end-for | - | 628.0 | 436.0 | -30.6% | faster |
| x-line-end-for-regex | - | 629.0 | 629.0 | +0.0% | same |
| x-once-end-for | - | 604.0 | 413.0 | -31.6% | faster |
| x-once-end-for-regex | - | 667.0 | 667.0 | +0.0% | same |
| x-once-start-for | - | 479.0 | 489.0 | +2.1% | slower |
| x-once-start-for-regex | - | 530.0 | 530.0 | +0.0% | same |
| x-pcre-line-end-3-for | - | 3,486 | 374.0 | -89.3% | faster |
| x-pcre-line-end-3-for-regex | - | 1,073 | 1,073 | +0.0% | same |
| x-pcre-line-end-for | - | 3,486 | 374.0 | -89.3% | faster |
| x-pcre-line-end-for-regex | - | 1,073 | 1,073 | +0.0% | same |
| x-pcre-line-end-kv-caps | - | 47,980 | 25,522 | -46.8% | faster |
| x-pcre-line-end-kv-caps-regex | - | 28,704 | 28,704 | +0.0% | same |
| x-pcre-line-end-kv-for | - | 47,099 | 6,919 | -85.3% | faster |
| x-pcre-line-end-kv-for-regex | - | 10,141 | 10,141 | +0.0% | same |
| x-pcre-line-end-lazy-for | - | 7,154 | 966.0 | -86.5% | faster |
| x-pcre-line-end-lazy-for-regex | - | 1,073 | 1,073 | +0.0% | same |
| x-pcre-line-end-lazy-for-stepped | - | 6,904 | 6,904 | +0.0% | same |
| x-pcre-line-end-list-for | - | 41,104 | 3,147 | -92.3% | faster, loses to x-pcre-line-end-list-for-regex by 0.3% |
| x-pcre-line-end-list-for-regex | - | 3,136 | 3,136 | +0.0% | same |
| x-set-ci-find | - | 339.0 | 250.0 | -26.3% | faster |
| x-set-ci-find-regex | - | 288.0 | 288.0 | +0.0% | same |
| x-set-find | - | 782.0 | 282.0 | -63.9% | faster |
| x-set-find-regex | - | 454.0 | 454.0 | +0.0% | same |
| x-split-count-regex-tier | - | 23,405 | 23,419 | +0.1% | same |
| x-split-count-regex-tier-regex | - | 33,904 | 33,904 | +0.0% | same |
| x-split-for-regex-tier | - | 33,562 | 33,543 | -0.1% | same |
| x-split-for-regex-tier-regex | - | 33,946 | 33,946 | +0.0% | same |
| x-start-class-find | - | 158.0 | 73.0 | -53.8% | faster |
| x-start-class-find-regex | - | 342.0 | 342.0 | +0.0% | same |
| x-start-digit-find | - | 337.0 | 339.0 | +0.6% | same |
| x-start-digit-find-regex | - | 360.0 | 360.0 | +0.0% | same |
| x-start-digits-find | - | 839.0 | 80.0 | -90.5% | faster |
| x-start-digits-find-regex | - | 348.0 | 348.0 | +0.0% | same |
| x-start-run-find | - | 254.0 | 70.0 | -72.4% | faster |
| x-start-run-find-regex | - | 273.0 | 273.0 | +0.0% | same |

## instr_syslog

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| cisco | - | 5,439 | 5,514 | +1.4% | same |
| no-timestamp | - | 3,328 | 3,397 | +2.1% | slower |
| nopri-lines | - | 2,329 | 2,385 | +2.4% | slower |
| plain-through-nopri | - | 3,548 | 3,621 | +2.1% | slower |
| plain3164 | - | 3,631 | 3,705 | +2.0% | slower |
| rfc5424 | - | 4,980 | 4,776 | -4.1% | faster |
| shaped-cisco-on | - | 3,526 | 3,596 | +2.0% | same |
| shaped-no-evidence | - | 3,356 | 3,426 | +2.1% | slower |

## instr_time

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| any_after_3/grippo-parse_any | - | 2,802 | 1,330 | -52.5% | faster |
| any_after_3/hand | - | 26,837 | 26,837 | +0.0% | same |
| any_after_3/time-0.3.55-description | - | 2,352 | 2,352 | +0.0% | same |
| any_first/grippo-parse_any | - | 1,635 | 271.3 | -83.4% | faster |
| clf/grippo-clf | - | 1,324 | 254.3 | -80.8% | faster |
| clf/grippo-strptime-jiff | - | 1,598 | 268.2 | -83.2% | faster |
| clf/hand | - | 9,773 | 9,739 | -0.3% | same |
| clf/time-0.3.55-description | - | 1,675 | 1,675 | +0.0% | same |
| epoch_float/grippo-parse_value | - | 1,412 | 95.0 | -93.3% | faster, loses to epoch_float/jiff-1.1.1-epoch by 4.4% |
| epoch_float/grippo-parse_value-abort | - | 1,412 | 93.0 | -93.4% | faster, loses to epoch_float/jiff-1.1.1-epoch by 2.2% |
| epoch_float/time-0.3.55-epoch | - | 240.0 | 240.0 | +0.0% | same |
| epoch_float_ms/grippo-parse_value | - | 1,468 | 97.0 | -93.4% | faster, loses to epoch_float_ms/jiff-1.1.1-epoch by 3.2% |
| epoch_float_ms/grippo-parse_value-abort | - | 1,468 | 95.0 | -93.5% | faster, loses to epoch_float_ms/jiff-1.1.1-epoch by 1.1% |
| epoch_float_ms/time-0.3.55-epoch | - | 243.0 | 243.0 | +0.0% | same |
| epoch_float_neg/grippo-parse_value | - | 1,470 | 95.0 | -93.5% | faster, loses to epoch_float_neg/jiff-1.1.1-epoch by 4.4% |
| epoch_float_neg/grippo-parse_value-abort | - | 1,470 | 93.0 | -93.7% | faster, loses to epoch_float_neg/jiff-1.1.1-epoch by 2.2% |
| epoch_float_neg/time-0.3.55-epoch | - | 248.0 | 248.0 | +0.0% | same |
| epoch_int/grippo-parse_value | - | 743.0 | 75.0 | -89.9% | faster, loses to epoch_int/jiff-1.1.1-epoch by 8.7% |
| epoch_int/grippo-parse_value-abort | - | 743.0 | 73.0 | -90.2% | faster, loses to epoch_int/jiff-1.1.1-epoch by 5.8% |
| epoch_int/hand | - | 4,404 | 4,382 | -0.5% | same |
| epoch_int/time-0.3.55-epoch | - | 190.0 | 190.0 | +0.0% | same |
| epoch_int_auto/grippo-parse_value | - | 814.5 | 105.0 | -87.1% | faster, loses to epoch_int_auto/jiff-1.1.1-epoch by 12.9% |
| epoch_int_auto/grippo-parse_value-abort | - | 814.5 | 103.0 | -87.4% | faster, loses to epoch_int_auto/jiff-1.1.1-epoch by 10.8% |
| epoch_int_auto/time-0.3.55-epoch | - | 265.0 | 265.0 | +0.0% | same |
| epoch_int_ms/grippo-parse_value | - | 809.5 | 88.0 | -89.1% | faster, loses to epoch_int_ms/jiff-1.1.1-epoch by 7.3% |
| epoch_int_ms/grippo-parse_value-abort | - | 809.5 | 86.0 | -89.4% | faster, loses to epoch_int_ms/jiff-1.1.1-epoch by 4.9% |
| epoch_int_ms/time-0.3.55-epoch | - | 253.0 | 253.0 | +0.0% | same |
| epoch_int_ns/grippo-parse_value | - | 1,277 | 90.0 | -93.0% | faster, loses to epoch_int_ns/jiff-1.1.1-epoch by 15.4% |
| epoch_int_ns/grippo-parse_value-abort | - | 1,277 | 89.0 | -93.0% | faster, loses to epoch_int_ns/jiff-1.1.1-epoch by 14.1% |
| epoch_int_ns/time-0.3.55-epoch | - | 205.0 | 205.0 | +0.0% | same |
| epoch_int_us/grippo-parse_value | - | 835.5 | 90.0 | -89.2% | faster, loses to epoch_int_us/jiff-1.1.1-epoch by 7.1% |
| epoch_int_us/grippo-parse_value-abort | - | 835.5 | 89.0 | -89.3% | faster, loses to epoch_int_us/jiff-1.1.1-epoch by 6.0% |
| epoch_int_us/time-0.3.55-epoch | - | 256.0 | 256.0 | +0.0% | same |
| epoch_ms/grippo-epoch | - | 449.5 | 163.0 | -63.7% | faster |
| epoch_ms/hand | - | 4,441 | 4,441 | +0.0% | same |
| epoch_ms/time-0.3.55-epoch | - | 395.0 | 395.0 | +0.0% | same |
| epoch_s/grippo-epoch | - | 395.0 | 154.0 | -61.0% | faster |
| epoch_s/hand | - | 4,479 | 4,479 | +0.0% | same |
| epoch_s/time-0.3.55-epoch | - | 303.0 | 303.0 | +0.0% | same |
| epoch_s_frac/grippo-epoch | - | 461.4 | 249.4 | -45.9% | faster |
| epoch_s_frac/time-0.3.55-epoch | - | 405.0 | 405.0 | +0.0% | same |
| epoch_text_auto/grippo-parse | - | 454.5 | 169.0 | -62.8% | faster |
| epoch_text_auto/time-0.3.55-epoch | - | 419.0 | 419.0 | +0.0% | same |
| epoch_uint_ms/grippo-parse_value | - | 794.5 | 84.0 | -89.4% | faster, loses to epoch_uint_ms/jiff-1.1.1-epoch by 2.4% |
| epoch_uint_ms/grippo-parse_value-abort | - | 794.5 | 82.0 | -89.7% | faster |
| epoch_uint_ms/time-0.3.55-epoch | - | 253.0 | 253.0 | +0.0% | same |
| epoch_uint_s/grippo-parse_value | - | 730.0 | 73.0 | -90.0% | faster, loses to epoch_uint_s/jiff-1.1.1-epoch by 5.8% |
| epoch_uint_s/grippo-parse_value-abort | - | 730.0 | 71.0 | -90.3% | faster, loses to epoch_uint_s/jiff-1.1.1-epoch by 2.9% |
| epoch_uint_s/time-0.3.55-epoch | - | 190.0 | 190.0 | +0.0% | same |
| held_int/grippo-parse_value | - | 741.0 | 92.0 | -87.6% | faster, loses to held_int/jiff-1.1.1-epoch by 27.8% |
| held_int/time-0.3.55-epoch | - | 192.0 | 192.0 | +0.0% | same |
| held_int_auto/grippo-parse_value | - | 812.5 | 125.0 | -84.6% | faster, loses to held_int_auto/jiff-1.1.1-epoch by 28.9% |
| held_int_auto/time-0.3.55-epoch | - | 270.0 | 270.0 | +0.0% | same |
| held_int_ms/grippo-parse_value | - | 807.5 | 105.0 | -87.0% | faster, loses to held_int_ms/jiff-1.1.1-epoch by 23.5% |
| held_int_ms/time-0.3.55-epoch | - | 258.0 | 258.0 | +0.0% | same |
| held_int_ns/grippo-parse_value | - | 1,275 | 109.0 | -91.5% | faster, loses to held_int_ns/jiff-1.1.1-epoch by 34.6% |
| held_int_ns/time-0.3.55-epoch | - | 207.0 | 207.0 | +0.0% | same |
| held_int_us/grippo-parse_value | - | 833.5 | 107.0 | -87.2% | faster, loses to held_int_us/jiff-1.1.1-epoch by 23.0% |
| held_int_us/time-0.3.55-epoch | - | 261.0 | 261.0 | +0.0% | same |
| http_date/grippo-rfc2822 | - | 1,078 | 304.5 | -71.8% | faster |
| http_date/hand | - | 13,531 | 13,456 | -0.6% | same |
| http_date/time-0.3.55-rfc2822 | - | 602.7 | 602.7 | +0.0% | same |
| invalid_clf/grippo-clf | - | 1,390 | 202.7 | -85.4% | faster |
| invalid_clf/grippo-strptime-jiff | - | 2,306 | 216.7 | -90.6% | faster |
| invalid_clf/hand | - | 11,035 | 11,035 | +0.0% | same |
| invalid_clf/time-0.3.55-description | - | 1,558 | 1,558 | +0.0% | same |
| invalid_form_iso/grippo-iso-grok | - | 158.0 | 65.0 | -58.9% | faster |
| invalid_form_iso/time-0.3.55-rfc3339 | - | 104.0 | 104.0 | +0.0% | same |
| invalid_http_date/grippo-rfc2822 | - | 1,387 | 221.4 | -84.0% | faster |
| invalid_http_date/hand | - | 11,931 | 11,931 | +0.0% | same |
| invalid_http_date/time-0.3.55-rfc2822 | - | 499.7 | 499.7 | +0.0% | same |
| invalid_iso/grippo-iso-grok | - | 883.1 | 134.3 | -84.8% | faster |
| invalid_iso/hand | - | 8,641 | 8,641 | +0.0% | same |
| invalid_iso/time-0.3.55-rfc3339 | - | 341.5 | 341.5 | +0.0% | same |
| invalid_syslog/grippo-java | - | 3,387 | 187.9 | -94.5% | faster |
| invalid_syslog/grippo-syslog | - | 1,321 | 173.9 | -86.8% | faster |
| invalid_syslog/hand | - | 26,669 | 27,671 | +3.8% | slower |
| invalid_ymd_hms/grippo-java | - | 1,918 | 179.7 | -90.6% | faster |
| invalid_ymd_hms/grippo-strptime-jiff | - | 1,914 | 179.7 | -90.6% | faster |
| invalid_ymd_hms/hand | - | 9,241 | 9,241 | +0.0% | same |
| invalid_ymd_hms/time-0.3.55-description | - | 1,230 | 1,230 | +0.0% | same |
| iso_grok_tail/grippo-iso-grok | - | 690.6 | 351.3 | -49.1% | faster |
| iso_offset/grippo-iso-grok | - | 809.7 | 344.7 | -57.4% | faster |
| iso_offset/hand | - | 4,720 | 4,720 | +0.0% | same |
| iso_offset/time-0.3.55-rfc3339 | - | 446.3 | 446.3 | +0.0% | same |
| iso_z/grippo-iso-grok | - | 760.0 | 323.9 | -57.4% | faster |
| iso_z/hand | - | 4,651 | 4,651 | +0.0% | same |
| iso_z/time-0.3.55-rfc3339 | - | 403.6 | 403.6 | +0.0% | same |
| java_z/grippo-java | - | 1,993 | 417.9 | -79.0% | faster |
| java_z/hand | - | 23,624 | 23,503 | -0.5% | same |
| rfc2822_named/grippo-rfc2822 | - | 1,036 | 301.5 | -70.9% | faster |
| splunk_n/grippo-percent-n | - | 1,809 | 334.5 | -81.5% | faster |
| splunk_n/hand | - | 13,013 | 13,013 | +0.0% | same |
| splunk_n/time-0.3.55-description | - | 1,486 | 1,486 | +0.0% | same |
| syslog_noyear/grippo-java | - | 1,686 | 237.8 | -85.9% | faster |
| syslog_noyear/grippo-syslog | - | 1,176 | 223.8 | -81.0% | faster |
| syslog_noyear/hand | - | 15,788 | 15,956 | +1.1% | same |
| syslog_noyear_nearest/grippo-syslog | - | 3,261 | 2,245 | -31.1% | faster |
| value_epoch/grippo-parse_value | - | 437.0 | 131.0 | -70.0% | faster |
| value_epoch/time-0.3.55-epoch | - | 303.0 | 303.0 | +0.0% | same |
| value_iso/grippo-parse_value | - | 851.7 | 383.7 | -54.9% | faster |
| value_iso/time-0.3.55-rfc3339 | - | 446.3 | 446.3 | +0.0% | same |
| ymd_hms_sydney/grippo-java | - | 1,753 | 505.7 | -71.2% | faster |
| ymd_hms_sydney/grippo-strptime-jiff | - | 1,570 | 505.7 | -67.8% | faster |
| ymd_hms_sydney/hand | - | 14,339 | 14,330 | -0.1% | same |
| ymd_hms_utc/grippo-java | - | 1,598 | 245.3 | -84.7% | faster |
| ymd_hms_utc/grippo-strptime-jiff | - | 1,415 | 245.3 | -82.7% | faster |
| ymd_hms_utc/hand | - | 11,324 | 11,324 | +0.0% | same |
| ymd_hms_utc/time-0.3.55-description | - | 1,280 | 1,280 | +0.0% | same |
| zone_ignored/grippo-iso-grok | - | 1,086 | 629.8 | -42.0% | faster |
| zone_ignored/hand | - | 5,971 | 5,970 | -0.0% | same |
| zone_named_text/grippo-java | - | 3,030 | 2,526 | -16.6% | faster |
| zone_rotating/grippo-java | - | 1,979 | 712.0 | -64.0% | faster |
| zone_rotating/hand | - | 14,285 | 14,276 | -0.1% | same |
| zone_rotating_wide/grippo-java | - | 3,079 | 2,500 | -18.8% | faster |

## instr_tokio

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| parse | - | 4,212 | 3,954 | -6.1% | faster |
| parse_sized | - | 4,216 | 3,956 | -6.2% | faster |
| scrub | - | 71,288 | 67,174 | -5.8% | faster |
| scrub_sized | - | 71,395 | 67,242 | -5.8% | faster |

## instr_ua

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| grippo/device | - | 47,984 | 49,358 | +2.9% | slower, loses to ua_parser/device by 4.7% |
| grippo/os | - | 6,415 | 6,407 | -0.1% | same |
| grippo/user_agent | - | 28,376 | 28,869 | +1.7% | same |
| ua_parser/device | - | 47,230 | 47,143 | -0.2% | same |
| ua_parser/os | - | 11,309 | 11,394 | +0.8% | same |
| ua_parser/user_agent | - | 31,684 | 31,642 | -0.1% | same |

## instr_w3c

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| csv | - | 570,667 | 570,718 | +0.0% | same |
| grippo | - | 68,364 | 40,005 | -41.5% | faster |
| split | - | 41,578 | 41,578 | +0.0% | same |

## instr_xml_fields

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| docs-hand | - | 785,577 | 785,570 | -0.0% | same |
| docs-hand-records | - | 1,122,969 | 1,122,880 | -0.0% | same |
| docs-hand-sonic | - | 1,003,106 | 996,716 | -0.6% | same |
| docs-hand-stream | - | 601,869 | 601,830 | -0.0% | same |
| docs-parse | - | 420,998 | 453,941 | +7.8% | slower |
| docs-records | - | 1,018,001 | 751,228 | -26.2% | faster |
| docs-tojson | - | 822,988 | 583,082 | -29.2% | faster |
| events-hand | - | 139,347 | 139,358 | +0.0% | same |
| events-hand-records | - | 213,533 | 213,335 | -0.1% | same |
| events-hand-sonic | - | 174,024 | 172,989 | -0.6% | same |
| events-hand-stream | - | 106,785 | 106,814 | +0.0% | same |
| events-parse | - | 72,683 | 75,121 | +3.4% | slower |
| events-records | - | 216,875 | 152,064 | -29.9% | faster |
| events-tojson | - | 178,423 | 113,634 | -36.3% | faster |

## instr_xml_reads

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| alone-hits4 | - | 19,323 | 19,236 | -0.5% | same |
| alone10 | - | 114,386 | 114,145 | -0.2% | same |
| alone2 | - | 17,663 | 17,637 | -0.1% | same |
| alone3 | - | 33,622 | 33,580 | -0.1% | same |
| alone5 | - | 64,962 | 64,911 | -0.1% | same |
| batch-hits4 | - | 11,236 | 11,352 | +1.0% | same |
| batch10 | - | 39,353 | 39,658 | +0.8% | same |
| batch2 | - | 17,568 | 17,691 | +0.7% | same |
| batch3 | - | 21,248 | 21,470 | +1.0% | same |
| batch5 | - | 27,940 | 28,085 | +0.5% | same |
| fill10-stage | - | 43,295 | 43,246 | -0.1% | same |
| sparse-find | - | 2,251 | 2,236 | -0.6% | same |
| sparse64-stage | - | 2,421 | 2,405 | -0.7% | same |
| sparse8-stage | - | 2,343 | 2,327 | -0.7% | same |

## instr_xml_repeats

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| deep-clone-pairs-2048 | - | 1,018 | 1,018 | +0.0% | same |
| deep-clone-pairs-256 | - | 862.0 | 862.0 | +0.0% | same |
| deep-write-to-2048 | - | 1,902 | 1,865 | -2.0% | same |
| deep-write-to-256 | - | 2,096 | 1,707 | -18.6% | faster |
| events-clone-pairs | - | 8,985 | 8,979 | -0.1% | same |
| events-out-bytes | - | 17,161 | 8,030 | -53.2% | faster |
| events-parse | - | 71,311 | 73,595 | +3.2% | slower |
| events-write-to | - | 13,511 | 4,377 | -67.6% | faster |
| renamed-clone-pairs-2048 | - | 1,997,522 | 1,991,840 | -0.3% | same |
| renamed-clone-pairs-256 | - | 107,373 | 107,389 | +0.0% | same |
| renamed-out-bytes-2048 | - | 1,152,915 | 620,873 | -46.1% | faster |
| renamed-out-bytes-256 | - | 156,313 | 80,597 | -48.4% | faster |
| renamed-write-to-2048 | - | 804,731 | 272,686 | -66.1% | faster |
| renamed-write-to-256 | - | 112,768 | 37,052 | -67.1% | faster |

## vs_crates

| Row | Tier | Before | After | Delta | Verdict |
| --- | --- | ---: | ---: | ---: | --- |
| access.grippo.early_miss | Field | 284.6 | 298.6 | +4.9% | slower |
| access.grippo.hit | Field | 9,496 | 9,720 | +2.4% | slower |
| access.grippo.late_miss | Field | 884.7 | 912.1 | +3.1% | slower |
| access.grok_crate.early_miss | - | 461,927 | 461,950 | +0.0% | same |
| access.grok_crate.hit | - | 18,067 | 18,088 | +0.1% | same |
| access.grok_crate.late_miss | - | 352,049 | 352,019 | -0.0% | same |
| access.regex.early_miss | - | 527.6 | 527.7 | +0.0% | same |
| access.regex.hit | - | 27,772 | 28,420 | +2.3% | slower |
| access.regex.late_miss | - | 3,228 | 3,227 | -0.0% | same |
| access.regex_reuse.early_miss | - | 339.6 | 339.6 | +0.0% | same |
| access.regex_reuse.hit | - | 27,600 | 28,248 | +2.3% | slower |
| access.regex_reuse.late_miss | - | 3,040 | 3,039 | -0.0% | same |
| access_anchored.grippo.early_miss | Field | 197.0 | 195.3 | -0.9% | same |
| access_anchored.grippo.hit | Field | 4,052 | 3,987 | -1.6% | same |
| access_anchored.grippo.late_miss | Field | 194.2 | 206.2 | +6.2% | slower |
| access_anchored.grok_crate.early_miss | - | 60,648 | 60,670 | +0.0% | same |
| access_anchored.grok_crate.hit | - | 16,085 | 16,104 | +0.1% | same |
| access_anchored.grok_crate.late_miss | - | 68,348 | 68,384 | +0.1% | same |
| access_anchored.regex.early_miss | - | 523.0 | 523.0 | +0.0% | same |
| access_anchored.regex.hit | - | 22,335 | 22,888 | +2.5% | slower |
| access_anchored.regex.late_miss | - | 669.3 | 669.5 | +0.0% | same |
| access_anchored.regex_reuse.early_miss | - | 335.0 | 335.0 | +0.0% | same |
| access_anchored.regex_reuse.hit | - | 22,149 | 22,703 | +2.5% | slower |
| access_anchored.regex_reuse.late_miss | - | 481.3 | 481.3 | +0.0% | same |
| firewall.grippo.early_miss | Field | 330.7 | 237.8 | -28.1% | faster |
| firewall.grippo.hit | Field | 9,399 | 9,799 | +4.3% | slower |
| firewall.grippo.late_miss | Field | 299.1 | 230.8 | -22.8% | faster |
| firewall.grok_crate.early_miss | - | 44,821 | 44,821 | +0.0% | same |
| firewall.grok_crate.hit | - | 15,684 | 15,683 | -0.0% | same |
| firewall.grok_crate.late_miss | - | 25,244 | 25,244 | +0.0% | same |
| firewall.regex.early_miss | - | 1,833 | 1,833 | +0.0% | same |
| firewall.regex.hit | - | 29,865 | 29,865 | +0.0% | same |
| firewall.regex.late_miss | - | 1,078 | 1,078 | +0.0% | same |
| firewall.regex_reuse.early_miss | - | 1,645 | 1,645 | +0.0% | same |
| firewall.regex_reuse.hit | - | 29,682 | 29,682 | +0.0% | same |
| firewall.regex_reuse.late_miss | - | 890.5 | 890.5 | +0.0% | same |
| firewall_anchored.grippo.early_miss | Field | 192.4 | 193.5 | +0.6% | same |
| firewall_anchored.grippo.hit | Field | 3,978 | 3,822 | -3.9% | faster |
| firewall_anchored.grippo.late_miss | Field | 207.8 | 209.0 | +0.6% | same |
| firewall_anchored.grok_crate.early_miss | - | 6,349 | 6,349 | +0.0% | same |
| firewall_anchored.grok_crate.hit | - | 15,018 | 15,051 | +0.2% | same |
| firewall_anchored.grok_crate.late_miss | - | 5,528 | 5,551 | +0.4% | same |
| firewall_anchored.regex.early_miss | - | 523.0 | 523.0 | +0.0% | same |
| firewall_anchored.regex.hit | - | 28,092 | 28,092 | +0.0% | same |
| firewall_anchored.regex.late_miss | - | 550.9 | 550.9 | +0.0% | same |
| firewall_anchored.regex_reuse.early_miss | - | 335.0 | 335.0 | +0.0% | same |
| firewall_anchored.regex_reuse.hit | - | 27,909 | 27,909 | +0.0% | same |
| firewall_anchored.regex_reuse.late_miss | - | 362.9 | 362.9 | +0.0% | same |
| kv.grippo.early_miss | Field | 328.5 | 334.5 | +1.8% | same |
| kv.grippo.hit | Field | 5,529 | 5,374 | -2.8% | faster |
| kv.grippo.late_miss | Field | 381.6 | 415.8 | +9.0% | slower |
| kv.grok_crate.early_miss | - | 1,180 | 1,180 | +0.0% | same |
| kv.grok_crate.hit | - | 10,902 | 11,140 | +2.2% | slower |
| kv.grok_crate.late_miss | - | 6,914 | 7,105 | +2.8% | slower |
| kv.regex.early_miss | - | 669.5 | 669.5 | +0.0% | same |
| kv.regex.hit | - | 17,890 | 17,890 | +0.0% | same |
| kv.regex.late_miss | - | 1,108 | 1,108 | +0.0% | same |
| kv.regex_reuse.early_miss | - | 488.5 | 488.5 | +0.0% | same |
| kv.regex_reuse.hit | - | 17,706 | 17,706 | -0.0% | same |
| kv.regex_reuse.late_miss | - | 926.8 | 926.9 | +0.0% | same |
| syslog.grippo.early_miss | Field | 3,343 | 3,343 | +0.0% | same |
| syslog.grippo.hit | Field | 9,660 | 9,791 | +1.4% | same |
| syslog.grippo.late_miss | Field | 4,053 | 4,054 | +0.0% | same |
| syslog.grok_crate.early_miss | - | 58,460 | 58,555 | +0.2% | same |
| syslog.grok_crate.hit | - | 15,480 | 15,572 | +0.6% | same |
| syslog.grok_crate.late_miss | - | 158,631 | 158,745 | +0.1% | same |
| syslog.regex.early_miss | - | 3,595 | 3,595 | -0.0% | same |
| syslog.regex.hit | - | 22,913 | 22,887 | -0.1% | same |
| syslog.regex.late_miss | - | 4,306 | 4,306 | -0.0% | same |
| syslog.regex_reuse.early_miss | - | 3,407 | 3,407 | -0.0% | same |
| syslog.regex_reuse.hit | - | 22,729 | 22,704 | -0.1% | same |
| syslog.regex_reuse.late_miss | - | 4,118 | 4,118 | +0.0% | same |
| syslog_anchored.grippo.early_miss | Field | 148.3 | 206.7 | +39.4% | slower |
| syslog_anchored.grippo.hit | Field | 2,340 | 2,335 | -0.2% | same |
| syslog_anchored.grippo.late_miss | Field | 331.4 | 323.2 | -2.5% | faster |
| syslog_anchored.grok_crate.early_miss | - | 22,446 | 22,510 | +0.3% | same |
| syslog_anchored.grok_crate.hit | - | 12,014 | 11,997 | -0.1% | same |
| syslog_anchored.grok_crate.late_miss | - | 57,571 | 57,544 | -0.0% | same |
| syslog_anchored.regex.early_miss | - | 523.0 | 523.0 | +0.0% | same |
| syslog_anchored.regex.hit | - | 18,354 | 18,329 | -0.1% | same |
| syslog_anchored.regex.late_miss | - | 593.0 | 593.0 | +0.0% | same |
| syslog_anchored.regex_reuse.early_miss | - | 335.0 | 335.0 | +0.0% | same |
| syslog_anchored.regex_reuse.hit | - | 18,168 | 18,143 | -0.1% | same |
| syslog_anchored.regex_reuse.late_miss | - | 405.0 | 405.0 | +0.0% | same |

## Rows without a figure on both trees

| Why | Rows |
| --- | ---: |
| No 0.4.0 figure: the row is not in that tree | 257 |
| No 0.4.0 figure: the 0.4.0 arm panicked or did not build | 50 |
| No 0.4.0 figure: its inputs are picked with Fields::write_json, new after v0.4.0 | 48 |
| No 0.4.0 figure: the example counts a kernel file v0.4.0 does not have | 25 |
| No 0.4.0 figure: grippo::ip::IpSet does not exist at v0.4.0 | 12 |
| No 0.4.0 figure: StreamSplit::Msgpack does not exist at v0.4.0 | 11 |
| No 0.4.0 figure: grippo::html does not exist at v0.4.0 | 2 |
| No 0.4.0 figure: the arm calls scrub_text, which v0.4.0 does not have | 1 |
| No 0.5.0 figure: the arm was renamed or removed (all `instr_time`, where the jiff and chrono arms carry their crate version) | 115 |

See [the benchmarks](benchmarks.md) for how each figure is measured.
