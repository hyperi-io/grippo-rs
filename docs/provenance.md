# Provenance

Some of grippo's code is carried forward from HYPERI PTY LIMITED's internal data-plane engine (BUSL-1.1). HYPERI PTY LIMITED owns that code and contributes it here under Apache-2.0. Everything else is moved from scalo-rs (HyperI's Rust runtime library, with scalo-py its Python twin), derived from the open-source code credited below or written new for grippo.

One HYPERI PTY LIMITED author wrote the carried-forward code. Each of its dialect rules fixed a failure seen on a production corpus, and each test pins that case.

This table lists each part of the engine and its place in grippo.

| Source module | In grippo |
| --- | --- |
| Field parsers: IP, network, numeric, string, timestamp | field parsers |
| Parser crate root, errors, manifest, bench | field parsers and the benches |
| Composite parser | not carried: the planner's chain replaces it |
| Regex wrapper | not carried: the `strmatch` Regex tier is the same engine |
| Grok dispatch, dialect rules, both-paths tests | grok and the planner |
| Grok bench | `crates/grippo/benches/grok.rs` |
| Regex cache | carried: `strmatch`'s `CachedRegex` |
| Detect scan: driver, signature types, verifiers | signature sets, mechanism only |
| Detect tables: generated source labels and markers | never: generated from the internal schema catalogue |

## Where the parsing and scrubbing code came from

The crate scaffold and the [tier](strmatch.md#tiers) enum are written new. This table covers the parser, format, grok, `strmatch`, scrub and time modules, grouped by how each arrived.

| Module | Origin |
| --- | --- |
| `strmatch` matcher and `scrub::field` masking | moved from scalo-rs, already Apache-2.0 |
| Stock grok pattern files | derived from the upstream grok library |
| Grok field parsers | written new from upstream definitions |
| Grok format definitions | written new from each format's documentation |
| Syslog, LEEF, CEF and CSV | written new to their RFCs and specs |
| NDJSON, GELF, HEC and Beats | written new on grippo's own readers |
| XML documents as fields | written new on quick-xml's events (MIT) |
| Formats: key=value, dissect, CRI container logs, access logs | written new |
| `strmatch` signature sets | written new on the detect scan's mechanism |
| `strmatch` glob and the `grippo-macros` macros | written new |
| Grok expander, dialects, parser, native steps | written new |
| Timestamps to instants | written new on jiff, strptime from chrono |
| Parser trait, chain driver, stock parsers, framing, config | written new |
| Secret scrubbing layer | written new on gitleaks's rule config |
| Scrub PII layer | written new to scalo-py's PII behaviour |

Credits behind those rows:

- Each stock grok pattern file says in its first line that it derives from the upstream grok pattern library (Apache-2.0), with corrections. `crates/grippo/LICENSES` holds the upstream licence and NOTICE. `grippo::grok_crate` copies the grok crate's default patterns, and one test file that crate's tests (Apache-2.0, licence beside the others).
- Grok field parsers take their definitions from the upstream grok library (see `crates/grippo/LICENSES`) and the internal engine's corrected set.
- KLOG, GLOG, NGINX_ERROR, INGRESS_NGINX, VPC_FLOW_V2 and ALB_ACCESS_LOG (`crates/grippo/src/sub/grok/grok/patterns/formats`) come from each format's documentation. That means the klog and glog header comments, nginx's `ngx_log.c` line prefix, ingress-nginx's default `upstreaminfo` log_format and the cloud provider's flow log and load balancer access log field tables.
- Cisco's ESM guide (<https://www.cisco.com/c/en/us/td/docs/ios/netmgmt/configuration/guide/12_2sr/nm_12_2sr_book/nm_esm_syslog.html>) and IOS XR logging guide (<https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/system_monitoring/configuration/guide/b_sysmon_cg43xxr12k/b_sysmon_cg43xr12k_chapter_0101.pdf>) supply the Cisco header lines the syslog tests quote.
- The strptime reader in the time module is ported from chrono (MIT or Apache-2.0), and the grok date matcher follows chrono's grammar. `crates/grippo/LICENSES` holds the MIT notice. The timestamp tests take their forms from dateparser (MIT).
- The secret rules are gitleaks's rule config (MIT) with grippo's own added, and `NOTICE` holds its notice. The scrub tests are checked against its answers.
- The PCRE2 dialect copies one table from PCRE2 (`BSD-3-Clause WITH PCRE2-exception`). The Windows zone names come from CLDR (Unicode License v3). The [OTLP](formats-data-reference.md#otlp-protobuf) schema comes from the OpenTelemetry protocol files (Apache-2.0). Each licence is in `crates/grippo/LICENSES`.
- Credential names and text masking keep the corpus tests they had in scalo-rs, and samples of scalo-py's output check the PII layer.

See [where grippo came from](origins.md) for the design story.
