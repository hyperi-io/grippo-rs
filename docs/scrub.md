# Scrub

Scrub finds secrets, credentials and personal data in a record's text and replaces each with a token. Its report counts what it found by rule and never holds a value. It is the Scrub box in [grippo architecture](architecture.md).

| Module | Features | Source | Rule config |
| --- | --- | --- | --- |
| `grippo::scrub` | `scrub`, `scrub-json` for a `serde_json::Value`, `record` for raw JSON, parser fields and any record that walks, `xml` with `record` for raw XML, `scrub-phone` for phone numbers | `crates/grippo/src/sub/scrub/scrub/` | `crates/grippo/src/sub/scrub/scrub/gitleaks.toml`, `crates/grippo/src/sub/scrub/scrub/grippo.toml` |

Build one `Scrubber` and share it across threads. `scrub_text`, `scrub_json` and `scrub_value` take their buffers from a pool the rules hold, one pair a calling thread. A thread that reads the counts, or scrubs in a hot loop, keeps a `ScrubScratch` and a `Report` and calls the `_with` form, as below. `with_buffers` lends the pooled pair to any `_with` call.

```rust
use grippo::scrub::{FindKind, RuleConfig, Scrubber};

let config = RuleConfig::from_toml(
    r#"
    [[rules]]
    id = "api-key"
    regex = '''key=([a-z0-9]+)'''
    entropy = 1.0

    [[rules.allowlists]]
    stopwords = ["example"]
    "#,
)
.unwrap();
let text = "key=ab key=x9q2 key=myexample key=z7k1";
let mask = Scrubber::new(&config).unwrap();
let mut scratch = mask.scratch();
let mut report = mask.report();
let out = mask
    .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
    .map(|b| String::from_utf8(b).unwrap());
assert_eq!(
    out.as_deref(),
    Some("key=ab key=[API_KEY_REDACTED] key=myexample key=[API_KEY_REDACTED]")
);
assert_eq!(report.count("api-key", FindKind::Redacted), 2);
assert_eq!(report.count("api-key", FindKind::LowEntropy), 1);
assert_eq!(report.count("api-key", FindKind::AllowlistedValue), 1);
```

`Scrubber::bundled()` builds the same thing from the bundled rules, with every layer on. `BUNDLED` is gitleaks' default rules followed by grippo's own, each with an id starting `grippo-`. Those find a private key cut before its END line, GitHub's 2026 installation token, Slack's rotated tokens, the password `mysql` takes glued to `-p` and the one `sqlcmd` takes after `-P`. `GITLEAKS` is gitleaks' rules alone.

## A whole record, in place or as a copy

Two calls take any record scrub reads whole. Both count into the `Report` you pass, adding to what's there.

| Call | Returns |
| --- | --- |
| `scrub_in_place_with(&mut record, &mut scratch, &mut report)` | `true` when it rewrote the record, `false` when it left it alone |
| `scrub_with(&record, &mut scratch, &mut report)` | `Cow::Borrowed(&record)` when nothing changed, else `Cow::Owned`, a new copy |

| Record | Features | When it doesn't read |
| --- | --- | --- |
| `TextBytes(Vec<u8>)`, free text | `scrub` | always reads |
| `serde_json::Value` | `scrub-json` | always reads |
| `parse::Fields` | `record`, `parse` | masked |
| `JsonBytes(Vec<u8>)` | `record` | masked |
| `XmlBytes(Vec<u8>)` | `record`, `xml` | masked |
| `LayeredBytes::new(plan, bytes)`, read through a `LayerPlan` | `record`, `parse` | masked |

Raw bytes don't say what format they are, so the newtype says it. Each record goes through its function in [Record calls](#record-calls), so the bytes and the counts are the same either way. A record of yours whose `Scrub::Error` is `Infallible` takes both calls.

The case this is for is a log line written into one buffer, record after record:

<!-- doctest: ignored, a fragment: `events`, `sink` and `JsonBytes` are the caller's -->
```rust,ignore
let scrubber = Scrubber::bundled().unwrap();
let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
let mut line = JsonBytes(Vec::with_capacity(1024));
for event in events {
    line.0.clear();
    serde_json::to_writer(&mut line.0, &event).unwrap();
    report.clear();
    scrubber.scrub_in_place_with(&mut line, &mut scratch, &mut report);
    sink.write_all(&line.0)?;
}
```

- A clean line stays where it is: no copy, and no allocation, since the walk keeps its buffers in `ScrubScratch`. A clean 128-byte line with every feature on makes 2 allocations, both in the phone parser, and none without `scrub-phone`. A string holding a JSON escape is still decoded into a new `String`.
- With a find, the line is spliced into the scratch and copied back over your buffer, which keeps its allocation where it's big enough.
- Neither call can fail: a record that doesn't read comes back masked ([A record that doesn't read](#a-record-that-doesnt-read)). A record of your own whose `Scrub::Error` isn't `Infallible` goes through `try_scrub_in_place_with` and `try_scrub_with`.

## What a clean line costs

The bench's `json_log_line` group, unpinned on the build host, median of three runs (1 Dec 2026): a clean 200-byte line takes 2.5 us in place and 2.4 us through `scrub_json_with`, a clean 1 KB line 9.7 us and 10.3 us, and a 200-byte line with a token 4.8 us and 4.6 us. Before the clean path was cut, in place, they took 5.1 us, 30.5 us and 7.9 us.

Most lines hold nothing to mask, so each layer rules a value out before its real work:

- The walk reads raw JSON once, checking it as it goes.
- A value runs the keyword pass only when it holds the first three bytes of some keyword, looked up a byte pair at a time in a table.
- The text layer reads a value only when it holds `:`, `=`, `?` or `&`, a `b` or `v` with room after it for a bearer token or a refused header, or a `-` or PowerShell dash that opens a command-line flag. A key there, and a field name with no parent, is spelled only when its letters and digits hold a whole term, so `user` and `receiver` don't pass for `userpw` and `recovery_code`. Text holding a `\b`, `\f`, `\n`, `\r` or `\t` is held only to a term's first three letters and digits (all of `pw`), because that escape decodes to a separator inside a quoted name.
- A PII check runs its pattern only on a value with as many digits and bytes as its shortest match, and the email check only on one with an `@` or `%`.

What's left on a clean line is the walk, each value's bookkeeping and the keyword table, which reads every byte of every value.

## Layers

A credential field name masks the whole value. Any other value goes through three text layers in order, each over what the last one wrote.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart TB
  accTitle: L4 Detail -- Scrub layers
  accDescr: A value under a credential field name becomes one token. Any other value passes through the secret rules, then credential pairs in the text, then the PII checks, and comes out as a masked copy.
  subgraph stage_1["Stage 1"]
    direction LR
    name{"<b>Credential name?</b>"}
    secret("<b>Secret rules</b>")
    whole(["<b>One token</b>"])
    pairs("<b>Credential pairs</b>")
  end
  subgraph stage_2["Stage 2"]
    direction LR
    pii("<b>PII checks</b>")
    masked(["<b>Masked copy</b>"])
  end
  name -->|"no"| secret
  name -->|"yes"| whole
  secret --> pairs
  pii --> masked
  stage_1 --> stage_2
  class name decision
  class secret,whole,pairs,pii,masked part
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
  style stage_1 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style stage_2 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
```

*Figure 1. L4 Detail -- Scrub layers. `scrub_text_with` starts at Secret rules, and `scrub_field_with` at the decision.* Up: [L3 Components -- grippo](architecture.md).

| Layer | `Layers` flag | What it finds |
| --- | --- | --- |
| Field | `FIELD` | A field name that ends in a credential term, `db_password`, `passcode`, `secretAccessKey` or `x-api-key`, or holds `password`, `passwd`, `passphrase`, `pw` or `authorization` as a whole word, as `password_confirmation` does. The whole value becomes `credential-field` |
| Secret | `SECRET` | gitleaks' rules. One keyword pass over the lower-cased text picks the rules worth running, and each runs its regex ASCII-only, as RE2 does |
| Text | `TEXT` | In free text, the value after a credential key (`password=x`, `--password x`, `Authorization: Basic ...`), URL passwords, bearer tokens, signed URL parameters and a header value an HTTP client's error quotes as refused (`Illegal header value b'...'`) |
| PII | `PII` | Card numbers, IBANs, email addresses, an apostrophe inside the name included as in `o'brien@example.ie` (a systemd unit such as `user@1000.service` is not one), phone numbers with `scrub-phone`, and a region's ids once it's named (see [Regional ids](#regional-ids)), each confirmed by its check |

- `scrub_field_with(path, value)` runs all four. `scrub_text_with` skips the Field layer, because it has no name to test.
- `except_fields(["event_data.TokenElevationType", "audit.*"])` leaves a path alone, exact or everything below a `.*`. A key holding a dot is quoted, `labels["app.kind"]`, as [parse.md](parse.md#field-names) writes it. An exception wins over a credential field name, and what it hides is still counted.
- Turn the Text layer off where it over-masks prose: `auth=basic user=bob` loses `user=bob`.
- A refused header value goes whole, auth scheme and all, since the error quotes the header's whole value. It runs past `\` escapes to its closing quote, or to the end of its line, and the quotes stay: `Illegal header value b'Basic dXNlcg==\nX: 1'` becomes `Illegal header value b'[CREDENTIAL_FIELD_REDACTED]'`.
- The Text and PII layers read each invalid UTF-8 sequence as one character, so `password=\xffhunter2` masks the whole value and `pan \xff 4111111111111111` keeps its anchor. Invalid bytes outside a mask come out as they went in, or as U+FFFD in a text holding a plane 15 private-use character or over 65,534 invalid sequences.
- The allowlists in a gitleaks config are honoured as gitleaks reads them, for its rules only. A config's global allowlist is written for secrets in source code, so a PII check never reads it: `allow` or `allow_rules` on the policy spares a PII match. The bundled config groups the global `(?i)^(?:true|false|null)$`, where gitleaks ships it ungrouped and so spares any value starting `true`, holding `false` or ending `null`.
- A Windows command line quotes its way past a key the Text layer reads as written: `-Pass"word"=x` isn't `password=x` to it. Split the line with `windows::normalized` first, as [windows.md](windows.md#masking-credentials-in-a-command-line) shows.
- With `scrub-json`, `scrub_value_with` scrubs a `serde_json::Value` in place, each scalar with its key path. An array element takes its array's key as its name. With `record`, the same rules run over any record: see [Structured records](#structured-records).

## How a find is confirmed

A rule with keywords runs its regex on text that names one of them, and a rule with none runs on every text.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart TB
  accTitle: L4 Detail -- Scrub secret rule
  accDescr: One keyword pass over a lower-cased copy of the text marks the rules whose keywords appear, and a rule with no keywords is always marked. A marked rule runs its regex. A find an allowlist matches, or one at or under the rule's entropy, is counted and left in the text. Any other find becomes a token.
  subgraph stage_1["Stage 1"]
    direction LR
    pass("<b>Keyword pass</b><br/><span>one signature set</span>")
    marked{"<b>Rule marked?</b>"}
    skip(["<b>Rule not run</b>"])
    regex("<b>Rule regex</b>")
  end
  subgraph stage_2["Stage 2"]
    direction LR
    keep{"<b>Find dropped?</b>"}
    token(["<b>Token written</b>"])
    counted(["<b>Counted and kept</b>"])
  end
  pass --> marked
  marked -->|"yes"| regex
  marked -.->|"no"| skip
  keep -->|"no"| token
  keep -.->|"yes"| counted
  stage_1 --> stage_2
  class marked,keep decision
  class pass,skip,regex,token,counted part
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
  style stage_1 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style stage_2 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
```

*Figure 2. L4 Detail -- Scrub secret rule. Under `Redaction::Observe` a kept find is counted and the text left alone.* Up: [L3 Components -- grippo](architecture.md).

A field name splits into words on separators and case changes. It's a credential when its last words, joined, spell a term, so `AWS_SECRET_ACCESS_KEY` matches and `TokenElevationType`, `PasswordLastSet` and `tokens_used` don't.

- A trailing `value`, `pem`, `hash`, `data`, `primary` or a version such as `v2` is read past: `api_token_value`, `privateKeyData`, `api_key_v2`.
- A bare `key` or `value` is a credential under a parent with a credential name, as under `client_auth`.
- A term of six letters or more may end a word part-way or take a plural `s`: `PGPASSWORD`, `passwords`. A shorter term's plural can be a count, so `tokens` masks a string but `max_tokens=4096` keeps its number.

A Luhn-valid number counts as a card when it's grouped as cards are printed (4-4-4-4, 4-6-5 or 4-6-4), or when a card word such as `card`, `cc`, `visa`, `ccnum` or `cardno` sits as a whole word or its plural in the 30 characters before it, or a card word in Chinese, Japanese, Korean or Russian sits anywhere in them. An IBAN needs mod 97 and its country's format. The national check some countries add, such as France's RIB key, isn't run. A phone number starts with `+` or the full-width plus U+FF0B, is parsed with no default region, and is kept when libphonenumber calls it valid.

### Regional ids

A national id is a bare digit run, so most 9-digit numbers in a log pass one country's check or another. They run only for the regions you name: `ScrubRules::builder().regions(["au"])` in Rust, `regions=["au"]` on `Scrubber` and `ScrubRules` in Python. `[pii] regions = ["au"]` in a config does the same. An unknown region fails the build and lists the known ones. Each id needs its check digit and a keyword as a whole word or its plural in the 30 characters before it, as in `TFNs` or `Tax File No`, or a key, a pair's name or a kind member holding one, as `{"type": "Medicare Card", "number": ...}` does. A keyword inside a longer word, as `abn` in `abnormally`, anchors nothing. A Rust test confirms each rate below.

| Region | Rule | Written | Check | Keywords | A random run passes |
| --- | --- | --- | --- | --- | --- |
| `au` | `au-abn` | 11 digits, `51 824 753 556` | first digit less 1, weights 10,1,3,5,7,9,11,13,15,17,19, sum mod 89 = 0 ([ABR](https://abr.business.gov.au/Help/AbnFormat)), first two digits 11 to 99 | `abn`, `australian business number` | 1 in 99 |
| `au` | `au-acn` | 9 digits, `004 085 616` | weights 8 down to 1 on digits 1-8, (10 - sum mod 10) mod 10 = digit 9 | `acn`, `australian company number` | 1 in 10 |
| `au` | `au-tfn` | 9 digits, `123 456 782`, or 8 for older non-individual ones | weights 1,4,3,7,5,8,6,9,10, sum mod 11 = 0, and for 8 digits any of 1,4,3,7,5,8,6,9 or 4,3,7,5,8,6,9,10 or 10,7,8,4,6,3,5,1 | `tfn`, `tfno`, `tax file number`, `tax file no` | 1 in 11, 1 in 4 at 8 digits |
| `au` | `au-medicare` | 10 digits, `2123 45670 1`, or 11 with the person on the card | first digit 2 to 6, weights 1,3,7,9,1,3,7,9 on digits 1-8, sum mod 10 = digit 9, issue digit 10 and person digit 11 not 0 | `medicare` | 1 in 22 |

The ATO and Services Australia publish no TFN or Medicare algorithm, so those two follow python-stdnum's. The ATO publishes no 8-digit TFN weights and public sources give three, so an 8-digit TFN passes by any of them. No LogFP member exempts a regional id: every one it confirms had its keyword.

The PII checks' patterns build into one search that reads a text once and says which checks have a candidate in it. Those checks run and the rest don't, so a line with no candidate costs that one pass.

In the PII patterns `\w` follows regex-syntax, which counts combining marks as word characters where Python's `re` doesn't. Text in NFC form is unaffected.

`scrub_value_with` reads a JSON number for a pattern only under a key that anchors a PII check, such as `card` or `pan`, so `"ts": 1764116553123` keeps its type and `"card": 4111111111111111` becomes `"[CREDIT_CARD_REDACTED]"`. A credential field name redacts any number or bool. `tests/fixtures/scrub/narrowing_fixtures.toml` holds these cases.

## LogFP: log false positives

LogFP lists values common in logs that a check would take for PII or a secret. A policy leaves each member but `DigitColumns` alone by default and counts it as `log_fp`. `log_fp([LogFp::EpochMs])` opts into one, `log_fp(LogFp::ALL)` into all, and the checks then read those values as any other. `DigitColumns` is checked by default, because a row's widths can't prove a card in it isn't one: `skip_log_fp([LogFp::DigitColumns])` leaves it, and the later of two calls naming a member wins. grippo-py takes `log_fp=["epoch_ms"]`, `log_fp="all"` and `skip_log_fp=["digit_columns"]`, and config takes the names below.

Sensitive context beats every member, Epoch included: `card=1748503543012` masks, though a bare `1748503543012` reads as `epoch_ms`.

A key or a word that anchors the check is that context, and a value under or after one is checked whatever it looks like. Today's card check takes a bare or ungrouped digit run only with such an anchor, so for it the bare-number members, `UuidTail` and `WinSid` apply only once a check to come takes a value without one. `Digest`, `SshAlgo` and `DigitColumns` apply now.

An exemption also needs no sensitive word anywhere in its unit: a word or name that anchors the check, or a credential's name at any word of any name or of up to 4 names on one line, as in `password_sha256` and `client:key_hash`. A key past 256 bytes counts as holding one. The unit is the whole text a call scrubs, a record's every name, value and namespace URI, a field's path and value, or an argument and its flag. Text that looks like a token counts as any other, and a record's names are checked with no exemption.

The tokens a call writes are in its unit too. A value left is held until the call ends, and masked if a token names a credential, as `[CREDIT_CARD_REDACTED]` and `[AWS_ACCESS_TOKEN_REDACTED]` do, or holds a word that anchors its check. A second scrub reads those tokens, so it changes nothing.

## LogFP members

Epoch numbers come first. A timestamp passes a weak checksum often, 1 in 10 millisecond timestamps passes Luhn. A number written with spaces, dashes or dots is checked either way.

| Member | Name | Default | Looks like | Checks | fp_estimate left | fp_estimate checked | Census |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Epoch` | `epoch` | left | bare 10 digits, 1,000,000,000 to 1,999,999,999 | none today | 0 | 0 today | 6,715 seen, 0 pass a check |
| `EpochMs` | `epoch_ms` | left | bare 13 digits, 1e12 to 2e12 | card | 0 | 0.100 (Luhn) | 1,112 seen, 74 pass |
| `EpochUs` | `epoch_us` | left | bare 16 digits, 1e15 to 2e15 | card | 0 | 0.100 | 7 seen |
| `EpochNs` | `epoch_ns` | left | bare 19 digits, 1e18 to 2e18, OTLP `timeUnixNano` | card | 0 | 0.100 | 103 seen |
| `Digest` | `digest` | left | hex of the length a field-name part gives: `md5` 32, `sha1` 40, `sha256` 64, `sha384` 96, `sha512` 128, each with or without `sum`, and `hash`, `sha`, `digest`, `checksum`, `fingerprint` or `thumbprint` 32, 40 or 64. Or 32 hex right after `MD5:`, or 64 hex or OpenSSH's 43 base64 right after `SHA256:`, any key before it named so too. The name is the rule's whole key, blanks and all. One holding any other word but one naming what was hashed, such as `file`, `content` or `key`, is no digest, as `api_hash` and `API Hash` aren't | a rule that sets `logFpDigest`: the bundled `generic-api-key`, or a custom rule that opts in | 0 | 0.817 to 1.000 (entropy gate) | 31 of 32 `generic-api-key` finds |
| `SshAlgo` | `ssh_algo` | left | a token that is exactly a name from IANA's SSH parameters registry or OpenSSH's `@openssh.com` names, as `chacha20-poly1305@openssh.com`. A mailbox at the same domain is checked | email | 0 | 1 | 22 of 957 email finds |
| `DigitColumns` | `digit_columns` | checked, so 0.100 by default | a card inside a row of six or more digit columns of one width, no card word before it, as in `Fan speeds ( 3000 ... )` | card | 0 | 0.100 | the one card find in 91,518 lines, 722 pass |
| `UuidTail` | `uuid_tail` | left | a GUID whose last two groups are digits | card | 0 | 0.100 | 158 pass |
| `Int64` | `int64` | left | 17 to 19 digits that fit a signed 64-bit integer: an HDFS block id after `blk_` or `blk_-`, or a bare one outside the epoch ranges under a name holding `id`, `count`, `counter`, `bytes`, `size`, `offset`, `seq`, `sequence` or `total` | card | 0 | 0.100 | 132 bare runs pass, before the name test |
| `WinSid` | `win_sid` | left | `S-1-5-21-...` sub-authorities | card | 0 | 0.100 | - |
| `Date8` | `date8` | left | bare `YYYYMMDD`, 1990 to 2039 | none today | 0 | 0 today | 0 pass a check |

fp_estimate is the share of a member's values a check takes: 0 while the member is left, and once it's checked, the share that pass the check, the rate an anchored value pays by default. Census counts come from a Python reading of the checks over 91,518 log lines, the committed corpus and loghub. "Pass" means the value passes the check's checksum with no anchor near, so it fires once one is. A Rust test confirms the Luhn rate.

Int64 needs its own evidence, a `blk_` or a counting name, because no context is no proof.

Each exemption skips only a value that reads as the log artefact itself. A card printed with its expiry and CVV in one run, `4111 1111 1111 1111 1227 123`, is no row of one width, so it's checked by default, and so is a key beside a `checksum` field.

A member reads the whole token, set apart by a blank, a quote, a bracket, `\`, `=`, `:`, `,`, `;` or `|`, so `1748503543012.5` is none. A GUID has 8-4-4-4-12 hex digits, a SID follows MS-DTYP 2.4.2.1 and a row has one kind of gap. A name in text anchors a check as a key does, so `creditCardNumber` counts.

## Structured records

A record's structure adds these rules to `scrub_field_with`, the same for every source:

- A number or bool is redacted only under a credential field name. A parser's `Hint::Int`, `Float` or `Bool` field counts as one, so 16 Luhn-valid digits from an `Int` field stay a number, as they do in JSON.
- A list or object under a credential field name goes whole, one token.
- A value under a credential name masks at any depth, however many keys sit between: `credentials.db.current` is masked, and `only_fields(["password.*"])` still masks inside a `password` above the scope. A scope below the name applies as written, so `only_fields(["password.a"])` masks `a` alone.
- A value that is a scheme and a credential, `Basic dXNlcjpwYXNz` or `Bearer ...`, masks under any name or none, as a URL's `user:pw@` password does.
- An exception below a credential list or object opens it: `except_fields(["password.b"])` keeps `b` and masks every other value inside. An exact exception on the list or object itself lifts its credential masking for what's inside, and each field inside still gets the name and text rules of its own.
- An exception on a list's path covers its items, a flag and its argument included, because a list element adds no key.
- A list element `[name, value]` whose name is a credential is a pair: the value is scrubbed as a field of that name.
- Every value under a key holding the word `headers`, as `request_headers` and `requestHeaders` do, masks by default: a member keyed by the header, whatever the header's name ends in, a `[name, value]` item or a `{"name": "Host", "value": ...}` member. An item's `name`, `key`, `field` or `header` member, alone or after `header` as `headerName` is, holds the header's name and stays. `except_fields(["<path>.headers.Host"])` keeps the Host header's value, `<path>` being where the `headers` list sits in the record. The header name is matched as the record writes it, so `headers.host` doesn't keep `Host`.

## Record calls

Each call scrubs one kind of record by those rules.

| Call | Feature | Record | Result |
| --- | --- | --- | --- |
| `scrub_value_with(&mut value)` | `scrub-json` | `serde_json::Value` | Changed in place, `true` when anything changed. A key holding a secret becomes the mask, and any other a layer changes what it writes ([Names](#names)) |
| `scrub_json_with(bytes)` | `record` | Raw JSON | `None` when nothing changed, else the record with each replaced value written as a JSON string at its place and every other byte as it was |
| `scrub_fields_with(&mut fields)` | `record`, `parse` | `parse::Fields` | Changed in place, `true` when anything changed. A replaced value becomes a `Hint::Text` field, a list or object under a credential name one field under that name, and a value inside a `Hint::Json` field is replaced in its JSON |
| `scrub_xml_with(bytes)` | `record`, `xml` | Raw XML | `None` when nothing changed, else the document with each replaced value written as escaped text at its place and every other byte as it was. An element with child elements under a credential name keeps its name and namespace declarations, and the token is its only content |
| `scrub_layered_with(plan, bytes)` | `record`, `parse` | Raw bytes read through `record::LayerPlan` | `None` when nothing changed, else the record with each layer's replaced values written into it and each layer written back into the one holding it, innermost first, in that layer's escaping. A value inside a layer is scrubbed under its full path, `doc.Event.password`. A value its layer can't hold with a token's brackets, such as a syslog hostname or tag, is written with every `[` and `]` dropped, `EMAIL_REDACTED`, and the other values keep theirs. A parser's layer that doesn't parse back as written either way fails closed ([record.md](record.md#layers)), and so does a find inside a decoded layer, which would need its bytes encoded again |
| `scrub_record_with(record, masked)` | `record` | Any `record::Walk` | `masked` gets each replaced value's `At` and new bytes, a key's place before its value's, in document order, to write back however the source needs. It's called only once every value has read. `Miss::Malformed`, with `masked` never called and nothing counted, for a record that doesn't walk, doesn't `read_whole()` or holds a value that can't be read: the record isn't scrubbed, so mask it rather than pass it on |

A number's text is read as `serde_json` writes it, so `1.5e3` and `1500.0` are the same value. A list or object is hashed as canonical JSON written from its walk, an object's members in key order, so its token is the same from a `Value`, raw JSON, fields and XML. Raw bytes skip the value tree: the bench's `json_record_indicative` group sets them against a parse, `scrub_value_with` and a serialise.

`scrub_record_with` is where another format plugs in. XML does: an element's local name is its key and an attribute's is `@name`, so `<password>` and `secret="..."` mask as the JSON keys `password` and `@secret` do. Text and attributes are scrubbed as strings, since XML has no numbers. An attribute isn't read as a pair name, except that `scrub_xml_with` keys a Windows event's `Data` by its `Name`: `<Data Name="Password">x</Data>` under `Event.EventData`, under a root `EventData` or as the root masks as `{"Password":"x"}` does. Elsewhere give the record keyed rules, `Xml::new(doc).with_keyed(&[Keyed::new("Event.EventData.Data", "Name")])`, and that element is the key `Password`: `scrub_record_with` masks it as it masks `{"Password":"x"}`, and `splice_text` writes the edits back ([xml.md](xml.md#as-a-record)).

## What a value is read under

`scrub_field_with` reads a value alone and, when its path holds the keyword of a rule whose match can hold `=` or a blank, or may leave its keyword out, again with those rules after the path's keys joined by `_`: as `api_hash=...`, and as `api hash: ...` when the value opens with a key and a separator. `{"api": {"hash": ...}}` reads as `api_hash=...` does. Where more than 24 bytes run from the keyword, the word holding it stands for the path, and every rule keyed anywhere in the path reads it. Each read is scanned on its own, and what one masks is masked whatever another left, so `{"token_note": "api_hash=..."}` masks the value though `token_note=` reads as an allowlisted find. A digest's `MD5:` or `SHA256:` prefix ends no read, so `api_hash=SHA256:...` masks. `scrub_argument_with` reads an argument after its flag the same way, and the flag names it for the PII checks as a key does, so `--card-number 4111111111111111` masks.

- The PII checks read every key of the path, so `{"card": {"number": ...}}` is a card as `{"card": ...}` is. An id or count word counts only in the last key.
- A member that names its object's kind, a key `type`, `kind`, `object`, `method`, `brand`, `scheme`, `class` or `category` or ending in one, sets an anchor word it holds above every other member: `{"payment_method": "card", "number": ...}` masks the number.
- A key ending in `name`, `key`, `field` or `header` names a pair's value and one ending in `value`, `values` or `val` holds it, in any case, as `ParameterKey` and `ParameterValue` do. An object of one of each reads the value under the name, so `{"name": "DB_PASSWORD", "value": ...}` masks as `{"DB_PASSWORD": ...}` does. With more of either, every value reads under the first name that is a credential. With no credential name, a lone `value` still reads under a lone `name`, so `{"name": "card", "displayName": "Visa", "value": ...}` is a card. A list item `[name, value]` reads its value under the name too, so `[["api_hash", h]]` masks. With no name, a kind member such as `type` or `kind` naming a credential names every value, so `{"type": "password", "value": ...}` masks. These are read in structured input only, so `[{"Name":"DB_PASSWORD","Value":"x"}]` masks as a JSON field and passes through `scrub_text`.
- An object whose `kind` is `Secret`, as a Kubernetes Secret is, has every member of its `data` and `stringData` masked, keys kept, whatever the credential terms. Only an exception on the member's own path keeps it. `metadata`, `type` and a ConfigMap's `data` stay as they are.
- A key ending in `Label` names the sibling keyed as the rest of it, so CEF's `cs1Label=Password cs1=...` masks `cs1`. A value both a label and a pair's name name masks when either is a credential.
- In a list, an item reads the item after it under its name as `scrub_argument_with` reads a flag, so `["mysql", "--db", "password", s]` masks `s`. In a list running curl, after `env`, `sudo` or another wrapper within its first 8 items, the `user:password` after `-u`, `--user`, `-U` or `--proxy-user`, or glued to `-u` or `-U`, masks its password alone, whatever the credential terms, as `scrub_argument_with` masks it after those flags from any program. Two `-U` parameters PowerShell's `curl` alias takes stay, only with the value that is not a password: `-Uri:` with a `scheme://` start and `-UseBasicParsing:` with `$true` or `$false`. Any other `-u...:` item is curl's `-u` and masks, so `-uri:hunter2` is user `ri` with password `hunter2`, and `-UserAgent:` and `-UnixSocket:` mask whatever their value. A bare word names the next item only in a list holding a flag such as `--db` or a switch with its value such as `--token=abc`, so a list of field names such as `["password", "username"]` names none.

`scrub_text_with` reads none of these as a pair, nor YAML text `api:\n  hash: h` or CSV text under a header row, though a rule can still match across a list item's `","`. Nor does it pair a flag with the next item of a JSON string list, so `{"argv":["mysql","--password","x"]}` comes back unchanged: parse the JSON first. Each scrubs through the record path once a parser has named its fields.

## A record that doesn't read

A record a scrub can't read, or can't write back, fails closed: it comes back masked and never as it came. Each mask counts as `malformed` on the credential-field row, at least one for every rejected record. Under `Redaction::Observe` the count is made and the record is left alone.

- Raw JSON that doesn't parse has every string, number and bare word the bytes let the scan delimit masked, keys included, because a failed parse has established no key or nesting and a colon after a token doesn't make it a field name. Only the delimiters and white space stay.
- Raw XML a walk doesn't read, UTF-8 well-formed XML, has every name, attribute value and run of text masked. Markup's `<`, `>`, `/` and `=`, a value's quotes and white space stay: `<r><password>x</password><a></r>` comes back as `<M><M>M</M><M></M>`, `M` the mask.
- In either, a string or value that never closes, or a record with no token in it, makes the whole record the mask.
- A layered record is masked whole when its first hop doesn't read it, a layer opens and its values don't walk, a field hop's path holds a second value, or a layer can't be written back. It is masked as raw JSON or XML is when its first layer read it as one, and is the mask alone when a parser read it or nothing did.
- Fields that don't walk, a name nested past 64 keys, or that hold a `Hint::Json` value that doesn't parse, have every value replaced by the mask as `Hint::Text`, one count each. A name holding a secret becomes the mask, and a key a layer changes what it writes. A parser's layer holding such a value masks its layered record whole.
- A layer that a format names and that format then refuses is malformed too, and masks its record whole: syslog's hint names a body that starts `CEF:`, and CEF's own `CEF:` marker names a field, read as bytes so a field that isn't UTF-8 is named too. A scope of `cef`, or below it, doesn't let such a value through.
- A layer nothing names, whose formats all refuse it, isn't malformed. The hop's `raw` fallback reads it as the plain value it is, and the text layers scrub it. Through `syslog > cef`, CEF refuses the body of 1,183 of the corpus's 1,185 syslog lines, and failing closed would mask each of them whole.

## Names

Every layer reads every name a record holds outside its values, within the [scope](#scope) and exceptions as a value is, and counts what it finds as a value's finds.

- A name a record can write text in is masked in place by the text and PII layers: a JSON key in raw JSON, a `serde_json::Value`, a JSON layer or a `Hint::Json` field, a key of a field's name, and the attribute a keyed rule names an XML element by. `{"alice@example.com":{"ms":3}}` comes back as `{"[EMAIL_REDACTED]":{"ms":3}}`.
- A field's name is read a key at a time, as the record reads it. A parser quotes a key holding a dot, `["alice@example.com"]`, so an address there is one key, and an RFC 5424 name such as `structured_data.exampleSDID@32473.iut` holds none. An XML name or instruction target is read whole, dots and all.
- A name no write-back can hold text in fails its record closed when those layers change it: an XML element's or attribute's name or namespace prefix, an instruction's target, and a parser's field name inside a layered record. So does a namespace declaration's URI, read decoded, and a keyed element's key a layer walked past.
- A name holding a secret fails its record closed wherever it's read, and so does a namespace URI holding one. Each name is read on its own, so no match runs across two. A field's name is read whole and a key at a time, each key unquoted and unescaped, so a rule anchored on one key matches it. A `serde_json::Value` has the key renamed to the mask instead, one malformed count each.
- Two names of one object that would read the same fail the record closed, as one would hide the other: two addresses under `Mask`, a secret key beside the mask, or a masked key beside one that reads as it. Fields compare their names a key at a time, so `["alice@example.com"].id` and `["bob@example.org"].status` fail closed, as do `["alice@example.com"]` and `["bob@example.org"].x`, a value and an object. A `serde_json::Value` becomes the mask, counted once. Names alike before stay alike, and `Hash` keeps two addresses apart.
- A name below a list or object replaced whole goes with it, unread. The mask is never read as a secret, so a scrubbed record scrubs again unchanged.

## Encoded command lines

A PowerShell `-EncodedCommand` holds its script as base64 of UTF-16LE, so no rule sees a secret in it. Decode the payload with `base64`, then `utf16le` ([parse.md](parse.md#text-decoders)), and give the script to `scrub_text_with`. A key in it is redacted, and a lone surrogate set to break the decode doesn't hide the key after it, since it reads as U+FFFD.

AWS's documented example key, `AKIAIOSFODNN7EXAMPLE`, stays in the text. gitleaks' `aws-access-token` rule lists it as a false positive.

## Scope

`only_fields(["cef"])` scrubs those paths and everything below them, and nothing else. A layer sits at its mount, so `cef` after `syslog > cef` scopes the scrub to the CEF layer, and `doc` after `ndjson > field("doc"):xml` to the XML in `doc`. Paths are written as `except_fields` writes them, so `cef.*` scopes the fields below `cef` and not `cef` itself.

- No scope scrubs every layer.
- A value outside the scope is left as it was and isn't counted. A list or object above a scoped path isn't masked whole under a credential name, and its members are walked.
- An exception inside the scope still wins: `only_fields(["doc"]).except_fields(["doc.Event.n"])` leaves `n` alone and counts it as `excepted_field`.
- A [name](#names) is read only where its value would be, so a key outside the scope or under an exception is left as it was and fails nothing.
- A keyed element's key a layer walked past has no path of its own, so it's read whatever the scope.
- `scrub_field_with` honours the scope. `scrub_text_with` has no path, so a scope doesn't reach it.
- A malformed scope path is skipped and listed in `skipped()`, or fails a `Strict` build, as a malformed exception does.
- Where a key or a scoped key is past ASCII, they match when their skeletons do, so a key in another Unicode normal form or with look-alike letters is in scope. An exception matches a key only as written, so it never hides a field it doesn't name.

## Rules and policies

A `Scrubber` is compiled rules plus a policy, and the rules are the cost. Compile them once as `ScrubRules` and build a policy for each way you scrub.

```rust
use grippo::scrub::ScrubRules;

let text = b"key=abc123";
let watch_only = false;
let rules = ScrubRules::bundled().unwrap();
let enforce = rules.policy().build().unwrap();
let observe = rules.policy().observe_all().build().unwrap();
let (mut scratch, mut report) = (rules.scratch(), rules.report());
let s = if watch_only { &observe } else { &enforce };
s.scrub_text_with(text, &mut scratch, &mut report);
```

- `ScrubRules` holds what changes the regexes and the keyword set: the `RuleConfig`, `keep`, `only_rules`, `without_rules`, `strictness` and which layers compile. It's `Clone` over an `Arc`. grippo keeps no cache, so you hold the rules as long as you want them, and the last clone frees them.
- A policy holds the rest: the layers to run, `credential_terms`, `except_fields`, `only_fields`, `redaction` and its hash key, `allow` and `allow_rules`, `observe_rules`, `observe_all` and `allow_marker`. Building one compiles no regex.
- A policy runs the layers the rules compiled or fewer, and asking for another is `ScrubError::LayersNotCompiled`. It can't drop one compiled rule, because the keyword set would still run. Leave a rule out with `without_rules` when you compile.
- Scratch and report belong to the rules, so one pair serves every policy over them. A pair from other rules is replaced on first use.
- A policy starts from the rules' `strictness`, so rules built `Strict` refuse a bad field path in the policy too. Set the policy's own to override it.
- `Scrubber::new(&config)` and `Scrubber::bundled()` are the default policy over freshly compiled rules.

## Rules by id

`without_rules`, `observe_rules` and `allow_rules` take rule ids: a config rule such as `github-pat`, a PII check from `PII_RULES` such as `email`, or `FIELD_RULE`. `only_rules` takes config rule ids and builds just those, leaving the PII and field layers as they are.

- A list fails at the level that names it, with `ScrubError::UnknownRules` naming each id no rule has and the list it came from. `only_rules` and `without_rules` fail when the rules compile, and `allow_rules` and `observe_rules` when the policy builds. A misspelt `observe_rules` id can't leave its rule redacting.
- A rule the layers or `keep` leave out is still known, and so is a path-gated rule the build skips.
- `FIELD_RULE` takes no allowlist, so `allow_rules` naming it is `ScrubError::FieldRuleAllowlist`.
- `known_rules(&config)` lists every id a build from that config accepts, with its layer, and reads no regex. Check a config's ids with it instead of a throwaway build.
- `Scrubber::rules()` lists the rules a built scrubber runs, and `ScrubRules::rules()` the rules compiled. A rule left out by id, by a skip or by the layers isn't in either. `FIELD_RULE` shows under both `field` and `text`.
- `Scrubber::skipped()` gives each `Skipped` a `target`, `SkipTarget::Rule(id)` or `SkipTarget::FieldPath(path)`. `ScrubRules::skipped()` lists the rules alone.

## Command rules in the bundled set

Two of grippo's bundled rules read a command's words through the `[rules.command]` table the opt-in rules below use, with `glued` and `next` flags.

- `grippo-mysql-password-flag` masks the password `mysql`, `mysqldump` and `mariadb` take straight after `-p` or `--password=`, so `mysql -P 3306 -u root -phunter2 db` masks `hunter2` and keeps the port. `-p'two words'` masks through its closing quote. A bare `-p` prompts and masks nothing.
- `grippo-sqlcmd-password-flag` masks the password `sqlcmd` and `bcp` take after `-P`, glued or as the next argument. An empty `""` is no password, and `-p` prints statistics.

Each password flag in a command masks, so `mysql -pold -pnew` masks both. An empty `""` or `''` glued to a flag is no password, so a later flag still masks.

## Opt-in rules

These rules aren't in the bundled set. `RuleSpec::opt_in(id)` returns one by id to push onto a config's `rules`, `BUNDLED` or your own, and it runs under its id as any rule does. The TOML below is the same rule, to append to a config file's `[[rules]]`.

The two `net` rules read the command's words instead of matching a regex, through a `[rules.command]` table:

- `programs` names the commands, with or without `.exe`, at any path, in any case. A digit, or an `n`, `r` or `t` in either case, escaped or not, before one doesn't hide it, as in the `00035net use` a script cuts its command from, a JSON string's `\r\nnet use` or the `p4ssinternet use` of a password run into the next command. So `internet use` and `dotnet use` start a command too, and a word after a share that follows one masks: masking a word costs less than leaking a password. Inside a JSON string a blank between it and `subcommand` may be an escape. A line opening on `"` is read for JSON strings, and so is one opening on `{` or `[` when a quote, a bracket, `-`, a digit, `true`, `false` or `null` comes next, so a `[INFO]` prefix reads as text. A `{` or `[` a quote follows starts JSON anywhere on the line, so a syslog prefix doesn't hide the record after it. Only a line opening on `{` or `[` and then a quote, a bracket, `true`, `false` or `null` is taken as JSON. Any other line read for JSON strings may be text, so what either reading takes masks. So is a string a `{`, `[`, `,` or `:` opens and a `,`, `}`, `]` or the line's end follows, read both ways to its close, so `app: "cmd": "net user bob\tp4ss",` masks `p4ss`. A `:` opens one only after a quoted key or before a blank, so a switch such as `/user:"bob` opens none. The text reading stops where the next command starts, since that command reads its own secret.
- `argument = n` masks the nth argument after `subcommand`, switches not counted. `afterUnc = true` masks the argument after the first `\\host\share`, or after one of the `afterSwitch` switches when no share comes first. A `\\host\share` after the switch is skipped when host and share are ASCII letters, digits, `.`, `-` and `_`, with a `$` ending the share, and the password is the argument after it, so `net use /user:bob \\srv\share p4ss` masks `p4ss`. Any other UNC there may be the password, so `net use /user:bob \\P@ss\w0rd! extra` masks both words. `glued` masks the rest of each argument starting with one of its flags, and `next` the argument after each one, each flag written with its dashes and compared with case. A rule with flags may leave `subcommand` empty and reads them anywhere after the program. A rule takes one of `argument`, `afterUnc` and flags.
- A switch, `*`, an empty `""` or `''`, `&&` and a redirect such as `2>nul` are no password. A `*` or `""` after a share reads on to the password after it.
- A line break ends the command, raw or escaped in a JSON string, unless `^` or a backtick stands right before it outside a quoted run. Inside one the break ends the run, as cmd ends it. A JSON string's closing quote ends it too. A `"` with a `,`, `}`, `]` or `:` and then a letter or digit straight after it closes no string, so `pa",zz` is one password.
- A bare `&` or `|` ends a password, as cmd starts the next command there. A share or user name runs on through them, and any value runs on through `;`, unless another command the rule reads follows. A `;` or escaped line break just before that command masks with the value.
- A quote left open stops at the line break or the next command, and masks from its first blank to its end.
- `""` and `\"` inside a double-quoted run read as the C runtime reads them, and so does a `"` mid-word that a later `"` closes, unless a `,`, `:`, quote or bracket stands before it. Where a closed quote after the switch holds a blank, the rule masks what the quote read as open would take too, unless a share follows the quote.
- A `"` straight after a password opens a run the C runtime reads on through, so `pa" zz` masks whole, unless it closes a quote open before it, as in `msg="net user bob pa" zz=1`.
- A token a scrub wrote, `[<RULE>_REDACTED]` or `[<RULE>_<32 hex>]` with an upper-case stem, bare or in quotes, is no password, so a scrubbed line scrubs to itself. `[MY_PASS]` and `[a_b]` are passwords.
- A command is read once, however many passwords its flags name. A rule's read of a text is bounded at four times its length and 1 KiB. Past the bound each command masks from its first word to the end of the text, or of the JSON string it is in. A command with no word after its subcommand masks nothing.

`windows-net-use-password` masks the password `net use` takes after its share or its `/user:` (or `/u:`) switch, quoted or bare, in a command line, a script block or a JSON string holding either. A drive such as `x:` after the switch masks with the password, or alone when none follows. An `http://` or `https://` target is a share, so `net use /user:bob https://host/dav p4ss` masks `p4ss`, with the target JSON-escaped or left open too. A second drive-shaped word is the password.

```toml
[[rules]]
id = "windows-net-use-password"
description = "The password net use takes after its share or /user: switch"
keywords = ["net"]

[rules.command]
programs = ["net", "net1"]
subcommand = "use"
afterUnc = true
afterSwitch = ["user", "u"]
```

`windows-net-user-password` masks the password `net user` (or `net1 user`) takes after the user name, in double or single quotes or bare. Switches such as `/add` may come before the name. `net user bob /active:yes` and `net user bob *` are left, though `*secret` masks. It reads `net user` in prose too, so a comment such as `net user since the password ...` masks `the`.

```toml
[[rules]]
id = "windows-net-user-password"
description = "The password net user takes after the user name"
keywords = ["net"]

[rules.command]
programs = ["net", "net1"]
subcommand = "user"
argument = 2
```

## Where a text value ends

- A value ends where its pair does: at a `,` or `;` before the next key, so `Server=db;Password=x;Database=app` keeps `;Database=app`, at a `)` or `]` closing what the pair sits in, and at the `"` closing a string the pair sits in, so `{"env":"PGPASSWORD=x","n":1}` stays JSON. A `,` or `;` with no key after it carries the value on.
- A `[` or `{` value runs to its balanced close, past spaces, line breaks and the brackets in its strings, so `{"password": ["x", "y"]}`, `password: {current: x}` and a pretty-printed list mask whole. Its mask takes the key's quotes, so `{"password":["x"]}` becomes `{"password":"[MASK]"}`, the token the field path writes. One that doesn't close within 4,096 bytes masks to the close of the string holding it, else to the end of its line. Outside a string, a `[` or `{` ending its line opens a pretty-printed value, read to its close however long, and masked to the end of the text when it doesn't close.
- Where the end is unsure, more is masked. A bracket or quote the value opens, and a character after `\`, end nothing, so `f(password=ab(c)d)` masks `ab(c)d`. The one exception is a `\"` closing a `\"` string the pair sits in, as in `msg=\"bad password: x\"` inside a JSON string. After `:`, a `,` before white space ends a value its brackets keep open, so `pin: x[1, 2]` keeps `, 2]`, but a value a `[` opens masks to its close, so `credentials: [Cred(user=x, source=null)]` masks whole. The next key may be in any script, quoted, or before any spelling of `:` or `=`.
- A quote right after a credential key that closes the quote the key opened, with another pair after it, ends an empty value, so `msg="password: " other=visible` keeps `other=visible`. Where the quote is left open on the rest of the line it opens the value instead, so `x='password: ' a="hunter2"'` masks `hunter2`. Inside a JSON string a `\"` string left open after it masks to the close of that string.
- A closed `"` or `'` stays around the mask: `password="x"` becomes `password="[MASK]"`. A custom mask is escaped for the quotes it sits in.
- A credential pair's value that is exactly a boolean literal (`true`, `false`, `yes`, `no`, `on`, `off`, `0` or `1`, in any case, quoted or bare) holds one bit and stays, so `TrustServerCertificate=no` and `password=yes` are left. A structured field under a credential name is still masked.
- `PWD=` in a sudo entry, `TTY=pts/0 ; PWD=/var/www/app ; USER=root`, is the working directory and is left alone. A `PWD=` anywhere else, a connection string's `Uid=sa;PWD=...;` included, is a password.

## Text, names and repeat scrubs

- Scrubbing text that is already scrubbed changes nothing and returns `None`. A value that is the mask, bare, in one pair of quotes or in `\"` quotes, is left alone, whichever pass wrote it, and so is a mask that punctuation follows up to a space or the next pair, as in `auth: [MASK]: unknown user`. A mask followed by more of a value, as in `[MASK]x` or `[MASK]!x`, starts a longer value, which is masked whole.
- Text spelled as a token is text, so `[CREDIT_CARD_REDACTED] 4111111111111111` is a card. A token's words anchor at full length, so a PII check that read a line before a token was written runs again. After 3 more runs it masks every candidate it confirms.
- `PWD=` in a sudo entry, `TTY=pts/0 ; PWD=/var/www/app ; USER=root`, is the working directory and is left alone. A `PWD=` anywhere else, a connection string's `Uid=sa;PWD=...;` included, is a password.
- A credential name's letters and digits are those of any script, in a structured field and in a key in free text alike.
- A key and its value, or an authorization scheme and its credentials, may be set apart by any blank (U+00A0, U+202F, U+3000 and the rest) but never by a line break. Groups of digits run on across a blank and any script's digits.
- A value in typographic quotes (U+201C and U+201D, U+2018 and U+2019, U+201E, or the guillemets U+00AB and U+00BB) is masked whole on its line, quotes and all.
- Bytes that aren't UTF-8 pass through a text scrub as they came in. A value that runs on through one is still masked whole.
- A custom mask inside a JSON string is escaped, so the record stays valid JSON.
- The PII layer reads digits of any script and any space separator, so a card in full-width or Arabic-Indic digits is a card as `4111 1111 1111 1111` is.
- A credential name is compared through its skeleton: a look-alike letter of another script, a full-width form, a zero-width character and a combining mark read as the ASCII word they imitate. ASCII is never remapped. The text written out is never the skeleton.
- A keyword and the text it gates are lower-cased the same way, a character at a time, so a keyword with an accented or Cyrillic letter gates the upper-case text it names.

## Keys in free text

- A key is read as a field name is. `user[password]=x`, `user%5Bpassword%5D=x` and `[password] => x` compare the last bracketed name, `password[]=x` the name before the brackets. Where the last name isn't a credential the whole key is compared, so `user[password][confirm]=x` masks.
- Syslog's `sshd[812]:` is a program and its process, never a key.
- `\"password\":\"x\"` inside a JSON string compares `password` and keeps its escaped quotes.
- A capitalised name of up to four words before a colon, `API Key:` or `Session ID:`, is one name.
- A dash or connector of any script (U+2011, U+FF3F), and an invalid UTF-8 sequence, joins a name's words as `-` does.
- After `Cookie:` or `Set-Cookie:`, a value opening with a `name=value` pair runs to the end of its line, or to the quote closing a string around it. A quoted cookie value, `token="x"`, `token=\"x\"` or `token= "x"`, is read to its close.
- After `X-Auth`, `Proxy-Authentication`, `Proxy Authentication`, `auth.header` or a name holding `authorization` or `authorisation`, with `:` or `=`, the value is a scheme and its credentials. A bare `auth:` masks one word, as it so often names a method or an outcome.
- After any other `key:`, a scheme and a credential, as in `X-Upstream: Basic dXNlcjpwYXNz`, mask the credential and keep the scheme. A credential is 8 or more token characters mixing two of lower case, upper case and digits after its first, so `Plan: Basic tier` and `Plan: Basic Enterprise` stay. A structured field holding only a scheme and a credential is masked whole, under any name or none.
- After a key holding an `auth` word and no other credential word, an outcome word (`SUCCEEDED`, `FAILED`, `denied`, `ok` and the like) stays, so `Authentication: FAILED` is left and `auth_password=FAILED` is masked.
- `--password x` and `-api-key x` mask the next shell word, unless it is another flag, and so does `–Password x` with PowerShell's en dash, em dash or horizontal bar (U+2013, U+2014, U+2015): quoted and bare pieces with no blank between them are one word, so `--password "a""b"` and `--password a"b"` mask whole. Outside any string a `\"` followed by a letter or digit is a shell's escaped quote, so `--password a\"b` masks whole, and a `\"` followed by punctuation still ends the value, as an escaped-JSON string's close does. After `--authorization` or a scheme the credentials are masked too. Any other flag's argument is read as text, so `--cmd "--password x"` masks. `--password=` ending a line or JSON string stays.
- On a cmdlet that also takes `-PassThru`, a bare `-Pass Foo` masks `Foo` as a password. It over-masks and never leaks, by design.
- A `name=` naming a credential masks the `value=` right after it, as PowerShell module logging writes `ParameterBinding(Connect-Thing): name="AdminPassword"; value="x"` and a config file writes `<add key="DbPassword" value="x"/>`. The keys are `name`, `key`, `field` or `header`, then `value` or `val`, with blanks and at most one `;`, `,` or `&` between them.
- A value in a `"` or `'` string, a flag's or a pair's, ends at that string's close, with or without a space before the next `,` or `}`. Inside `\"`, `\\\"` is part of the value.
- A wrapper such as `Some(...)` inside a `"` or `\"` string never reads past that string's close. A quote left open there stops at the close when a pair or the line's end follows, and masks on over a bare word, so `say "hi password='x" y` masks `y`. A doubled or backtick-escaped quote with no close masks to the end of its line, or stops at the first doubled quote when a `=`, `:`, `,`, `;`, `}` or `]` comes before the line ends.
- A generic key ending at a stray quote takes the word glued to it, so `val=Zq0b1cde"Zq00a0a0` masks whole. The key ends at the quote where the quote closes the key's own string, where the word starts a pair or names a scheme, and where a word without digits isn't the last in its string or line.
- A name holding `password`, `passwd`, `passphrase`, `pw`, `authorization` or `authorisation` as a whole word is a credential, `password_confirmation`, `user_pw_new` and `AuthorizationHeader` included, unless a later word says it is about the credential, as `PasswordLastSet`, `password_min_length` and `authorization_status` do. `authorized` holds no such word.
- In plain text the layer reads no XML element, SQL `IDENTIFIED BY` or name/value object: `<password>x</password>`, `ALTER USER bob IDENTIFIED BY 'x'` and `{"name":"password","value":"x"}` pass through. The XML and JSON layers cover structured input.

## Credentials it doesn't find

These pass through the default policy. Issue [#21](https://github.com/hyperi-io/grippo-rs/issues/21) tracks them.

- Text named by an XML attribute outside a Windows event's `Data`, through `scrub_xml_with`.
- Names that don't end in a credential term past the default list, which holds `dbpass`, `adminpwd`, `authtoken`, `PHPSESSID`, `SECRET_KEY_BASE` and others products use. Add the ones you see through `credential_terms`.
- A short password flag of a program no bundled command rule reads.

## Separators, escapes and terms

- A key and its value may be set apart by a full-width or small colon or equals sign (U+FF1A, U+FE55, U+FE13, U+FF1D, U+FE66), by `%3A` or `%3D` or their twice-encoded `%253A` and `%253D`, or by `=>`, `:=` or `::=`. A quoted word after another `=>` is that `=>`'s value, so `handler => 'token' => 'abc'` stays, but a bare one is a key, so `x => passwd => p4ss` masks. `==` compares and is no separator. A value after `%3D` runs to the next space or `&`, so `%26` doesn't end it and what follows is masked with it.
- A JSON `\u` escape in a key reads as the character it writes, in text and in a field name alike. An ANSI colour sequence, `ESC [` and `m`, inside a key or between a key, its separator and its value is skipped and stays in the text. Other terminal sequences are no gap.
- The 30 characters searched for a keyword count neither a combining mark nor a character that prints nothing, and at most 120 are read. A token another layer wrote counts as one, whatever its rule id, so `creditcard: seen, 4111111111111111` keeps its anchor once `seen` is masked. A field's key counts as a word before its value, split at `_`, `-` and case: `{"pan": "4111111111111111"}` and `{"ccNum": ...}` are anchored.
- An address's domain parts at any dot IDNA reads as one (U+3002, U+FF0E, U+FF61), and its last part holds a letter.
- A value wrapped as `Name(...)` is masked whole when the name is letters and digits of any script. So is a bare `(...)` that closes, as in `password: (abcdef, hunter2xyz)`.
- After a colon, a YAML `!tag` or `&anchor` masks with the value after it on its line, or as far as a quote after it left open runs, and a `|` or `>` block header masks the lines indented under it.
- A secret takes the combining marks after it, so none is left to sit on the token.
- A credential term with no letter or digit is a build error, as an unknown rule id is. A term is compared as a name is, through its skeleton and case folded, so one in any script matches. A combining mark in a term reads as the letter it sits on: `i`, U+0307 and `d` is the term `id`.

## Cards and account numbers

- A gap between a card's digits holds up to three spaces, tabs, dashes, dots or underscores, so `4111 - 1111 - 1111 - 1111` and `4111_1111_1111_1111` are cards beside a card word. With no card word, only a 4-4-4-4, 4-6-5 or 4-6-4 grouping of spaces or dashes, the same gap throughout, makes a card. Dots alone never do, since versions and addresses use them.
- Characters that print nothing and combining marks don't split a card's digits, so a keycap digit, `4` with U+FE0F and U+20E3, reads as `4`. Superscript digits read as the digits they raise.
- A card has no ASCII letter, digit or `_` beside it, so one set straight after text in a script written without spaces is found, and an IBAN is too. A Chinese, Japanese, Korean or Russian word for a card counts as `card` does. A card word joined to a digit or a letter with case, accented or not, is part of a longer word and doesn't.
- An IBAN reads in either case, its groups set apart by up to three of the characters a card's are. An id the check rejects is tried again at each shorter end, so `IBAN GB82WEST12345698765432 100 EUR` and `+14155552671 2024-01-01T10:00` are found.

## Where it differs from gitleaks

The gitleaks v8.30.1 default rules agree with gitleaks on all 6,306 of that release's test strings, and a test runs every one with `AllowMarker::Honour`. The differences are deliberate:

- gitleaks reads `regexTarget = "line"` against the first finding's line in a fragment. grippo reads each finding's line.
- Go's `\s` leaves out vertical tab. regex-syntax's ASCII `\s` includes it.
- A rule reads a space of another script, U+00A0, U+3000 and the rest, as `\s`, so a secret that must end at white space is found before one. gitleaks' `\s` is ASCII only.
- Rules gated on a file path are left out, as text has no path.
- A `gitleaks:allow` on a line is ignored by default, because whoever writes a line controls it. `AllowMarker::Honour` restores gitleaks' behaviour.
- A rule reads on from the end of each secret it finds, so the text a match reads after its secret can start the next match.
- A find an allowlist or the entropy gate leaves hides nothing. gitleaks reads on past its end, and grippo from a character past its start, so `api_hash=...` inside an allowlisted `token_note=api_hash=...` is found. A match giving the same secret again is passed over. Those reads cover at most four times the text and 1 KiB, and a find past that is masked, so the work stays linear.
- A config key grippo doesn't know fails the read, so a misspelt `condition` can't widen an allowlist. gitleaks' own `title`, `minVersion`, `description` and `tags` read and do nothing, and `[extend]` isn't supported. An older config's one `[rules.allowlist]` reads as the rule's first allowlist.

The gitleaks rules are v8.30.1, named in the header of `gitleaks.toml`, and grippo's own sit in `grippo.toml`. `scripts/gitleaks_rules.py` fetches a release (the latest, or `--tag`), applies the changes above and prints the rules added, removed and changed, and `.github/workflows/gitleaks-rules.yml` runs it each week and opens a pull request when the file changes. An agent reviews that pull request and it is never merged on green CI alone: it reads the rules diff, runs the scrub parity tests, and reads the fp recount and the corpus FP tables, then holds back any rule that raises false positives. Each release cut refreshes the rules first.

## Tokens and the report

| `Redaction` | Writes |
| --- | --- |
| `Mask`, the default | `[<RULE>_REDACTED]`, the rule id upper-cased with `-` as `_`: `[AWS_ACCESS_TOKEN_REDACTED]`, `[EMAIL_REDACTED]` |
| `Hash(key)` | `[<RULE>_<32 hex>]`, the first 16 bytes of HMAC-SHA384 over the secret, so one value hashes the same on every host that shares the key |
| `Observe` | Nothing. It counts and leaves the bytes alone |

A value written exactly as a token is left as it is, so a second scrub changes nothing.

Overlapping secrets become one token, for the one that starts first. Under `Hash`, a credential the text layer finds gets the token the field layer writes for the same value, read without its quotes and with a double-quoted value's JSON escapes undone, so `password='x'` in a line and `{"password":"x"}` in a record match. A scheme and a credential hash by the credential alone in both layers, so `Authorization: Basic dXNl...` in a line and `{"auth":"Basic dXNl..."}` in a record match. `rule_token(id)` gives a rule's `<RULE>` stem. `HASH_ALGORITHM` names the hash, for a parity manifest to compare.

`HashKey::new` takes a key of `MIN_HASH_KEY`, 16 bytes, or more. A shorter key can be found by trying keys against one token, and with it a hashed card number or short id found by trying every value. `HashKey::new_short` takes one, to match tokens an older short key wrote. Neither takes an empty key.

`Report` counts by rule and kind: `redacted`, `observed`, `allowlisted_value`, `low_entropy`, `excepted_field`, `malformed`, `log_fp`. Each row has its layer, `secret`, `field`, `text` or `pii`, and never a matched value or where it was. A build is `Strictness::Strict` by default: a rule or field path it can't run fails the build, so a scrubber that builds runs every check it was given. `Strictness::Lenient` leaves those out and `Scrubber::skipped()` lists them and why. A rule gated on a file path, which text never has, is listed there either way and fails no build.

## For AI agents

- Build one `Scrubber` at startup, never per record. Give each thread a `scratch()` and a `report()`, and `clear()` the report between records.
- Compile `ScrubRules` once for as many policies as you run. Don't build a second `Scrubber` to change a credential term or to observe.
- Use `scrub_field_with` with the key path when the record has structure. A credential field name masks the whole value with no regex run.
- For a whole record, use `scrub_in_place_with` or `scrub_with` with the record's own type: `JsonBytes`, `XmlBytes` or `LayeredBytes` for raw bytes, `Fields` for a parser chain's output. Don't serialise fields to JSON to scrub them.
- To scrub one layer of a nested record, scope it with `only_fields` at the layer's mount. Don't open the layer and scrub it yourself.
- Put a field that legitimately holds data that looks like a credential in `except_fields`. Don't filter the output afterwards.
- Never log a `Finding`'s bytes. Log the `Report`.
