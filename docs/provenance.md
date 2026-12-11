# Provenance

Some of grippo's code is carried forward from HYPERI PTY LIMITED's internal data-plane engine (BUSL-1.1). HYPERI PTY LIMITED owns that code and contributes it here under Apache-2.0. Everything else is written new for grippo.

The source is revision a3b4d62dca. At that revision the carried-forward candidates are 7,653 lines in 19 files with 178 tests, from 21 commits by one HYPERI PTY LIMITED author between 2026-03-03 and 2026-11-11. The dialect rules and their tests matter most: each rule fixed a failure seen on a production corpus, and its test pins that case.

What the source holds, and where each part goes:

| Source module | Files | Lines | Tests | Where it goes in grippo |
| --- | --- | --- | --- | --- |
| Field parsers: IP, network, numeric, string, timestamp | 5 | 2,057 | 104 | field parsers |
| Parser crate root, errors, manifest, bench | 4 | 330 | 5 | field parsers and the benches |
| Composite parser | 1 | 316 | 8 | not carried: the planner's chain replaces it |
| Regex wrapper | 1 | 184 | 7 | not carried: strmatch's Regex tier is the same engine |
| Grok dispatch, dialect rules, both-paths tests | 1 | 1,820 | 44 | grok and the planner |
| Grok bench | 1 | 198 | 0 | `crates/grippo/benches/grok.rs` |
| Regex cache | 1 | 324 | 4 | to be decided when the core lands |
| Detect scan: driver, signature types, verifiers | 3 | 793 | 6 | signature sets, mechanism only |
| Detect tables: generated source labels and markers | 2 | 1,631 | 0 | never: generated from the internal schema catalogue |
| Total | 19 | 7,653 | 178 | |

The crate scaffold and the tier enum are written new. Each grippo module and where it came from:

| grippo module | Status | Source lines | Source tests | grippo lines | grippo tests |
| --- | --- | --- | --- | --- | --- |
| strmatch: matcher, classifier, plan | moved from scalo-rs, already Apache-2.0 | 2,676 | 61 | 2,620 | 61 |
| strmatch signature sets | written new on the detect scan's mechanism: one overlapping pass, every-of bitmask, verify at a hit | 793 | 6 | 577 | 10 |
| tier enum | written new | - | - | 162 | 2 |
| field: 40 grok field parsers | written new, definitions from the upstream grok library (see NOTICE) and the internal engine's corrected set | - | - | 1,169 | 5, two 4,096-case proptests |
| grok: the 22 pattern files (crates/grippo/src/sub/grok_patterns/patterns) | derived from the upstream grok pattern library (Apache-2.0), with corrections. Each file's first line says so, and crates/grippo/LICENSES holds the upstream licence and NOTICE | - | - | - | the stock agreement and corpus tests |
| grok: KLOG, GLOG, NGINX_ERROR, INGRESS_NGINX, VPC_FLOW_V2, ALB_ACCESS_LOG (crates/grippo/src/sub/grok/grok/patterns/formats) | written new from each format's documentation: the klog and glog header comments, nginx's ngx_log.c line prefix, ingress-nginx's default upstreaminfo log_format, and the cloud provider's flow log and load balancer access log field tables | - | - | 26 | 1 |
| format: syslog RFC 5424 and 3164 | written new to the RFCs, with Cisco header test lines quoted from Cisco's ESM guide (<https://www.cisco.com/c/en/us/td/docs/ios/netmgmt/configuration/guide/12_2sr/nm_12_2sr_book/nm_esm_syslog.html>) and IOS XR logging guide (<https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/system_monitoring/configuration/guide/b_sysmon_cg43xxr12k/b_sysmon_cg43xr12k_chapter_0101.pdf>) | - | - | 724 | 12 |
| format: LEEF 1.0 and 2.0 | written new to the LEEF spec | - | - | 223 | 3 |
| format: NDJSON | written new: a one-pass serde visitor on sonic-rs (x86_64, aarch64) and serde_json | - | - | 1,051 | 11, two of them proptests, and 1 over local real lines |
| format: stock parsers through the chain driver: bodies, values, detection, fallbacks and bounds | written new | - | - | 1,166 | 26, and 1 over local real lines |
| format: GELF | written new on the NDJSON walker | - | - | 117 | 2 |
| format: HEC and Beats | written new on the NDJSON walker | - | - | 511 | 9, and 6 over real exporter and shipper output |
| format: CSV | written new to RFC 4180 | - | - | 260 | 3 |
| format: key=value | written new | - | - | 265 | 3 |
| format: dissect | written new | - | - | 289 | 3 |
| format: CRI container logs | written new | - | - | 147 | 2 |
| format: access log formats | written new | - | - | 185 | 2 |
| format: CEF | written new to the CEF spec | - | - | 269 | 5 |
| format: XML documents as fields | written new on quick-xml's events (MIT) | - | - | 555 | 8, two of them proptests, one against `xml::to_json` |
| grok: expander, dialects, parser, native steps | written new | - | - | 1,388 | 15, one a 4,096-case both-paths proptest over 10 patterns |
| time: timestamps to instants | written new, on jiff, timestamp forms for tests from dateparser 0.3.1 (MIT) | - | - | 417 | 5 (17 format rows, 25 dateparser rows, 11 dialect rows, 11 errors) |
| strmatch glob | written new | - | - | 305 | 4 |
| grippo-macros: pattern! and glob! | written new | - | - | 147 | 5 UI cases |
| parse: Parser trait, sink, chain grammar, chain driver, trace, framing, config | written new | - | - | 3,008 | 13 |
| scrub: secret layer, redaction, report | written new, tested against gitleaks v8.30.1's answers | - | - | 1,412 | 18, one over all 6,306 gitleaks vectors |
| scrub::field: credential names and text masking | moved from scalo-rs src/logger/credential.rs, already Apache-2.0, with its corpus tests | 1,464 | 27 | 1,228 | 27 |
| scrub PII layer | written new to scalo-py's L3 semantics | - | - | 315 | 4, one over 60 samples of scalo-py's output |
