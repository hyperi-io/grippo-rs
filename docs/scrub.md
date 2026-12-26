# Scrub

Scrub finds secrets, credentials and personal data in a record's text and replaces each with a token. Its report counts what it found by rule and never holds a value. It is the Scrub box in [grippo architecture](architecture.md).

Scrub stops a secret that a program logged by accident from leaving in a record. It isn't a defence against someone hiding one on purpose.

Scrub lives in `grippo::scrub`, in `crates/grippo/src/sub/scrub/scrub/`. The bundled rules are `gitleaks.toml` and `grippo.toml` in that directory. These features switch on what it reads. `scrub` includes `record`:

| Feature | Adds |
| --- | --- |
| `scrub` | Text, raw JSON and any record that walks |
| `scrub-json` | A `serde_json::Value` |
| `parse` | Parser fields and layered records, with `scrub` |
| `xml` | Raw XML, with `scrub` |
| `scrub-phone` | Phone numbers, and building it needs `protoc` installed |

Build one `Scrubber` and share it across threads, never one a record. `scrub_text`, `scrub_json` and `scrub_value` take their buffers from a pool the rules hold, one pair a calling thread. A thread that reads the counts, or scrubs in a hot loop, keeps a `ScrubScratch` and a `Report` and calls the `_with` form shown next. `with_buffers` lends the pooled pair to any `_with` call. Clear the `Report` between records. Every `_with` call takes the `ScrubScratch` and `Report` after the record, and this page writes them as `...` in a signature. `scrub_record_with` takes its `masked` callback after them.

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

`Scrubber::bundled()` builds the same thing from the bundled rules, with every layer on. `BUNDLED` is gitleaks' default rules followed by grippo's own, each with an id starting `grippo-`. Those find a private key cut before its END line, GitHub's installation token, Slack's rotated tokens, the password `mysql` takes glued to `-p` and the one `sqlcmd` takes after `-P`. `GITLEAKS` is gitleaks' rules alone.

## What scrub promises

Every line holds for masking, under the layers, scope, exceptions and names the caller set. Observe mode reports and changes nothing.

1. In a record, whether JSON, XML, parsed fields or live Python objects, a value under a credential name is masked whole. So is a generic name under one, as in `tls.key`, the second item of a `[name, value]` pair, and a value beside a `name` member that holds one, as in `{"name":"DB_PASSWORD","value":"..."}`. The record comes back unchanged, masked and still valid, or, where it can't be masked safely, replaced by a fixed valid stand-in of the same kind: an object stays an object.
2. JSON held in a string is read as JSON by the record calls, through 2 such strings. A string that isn't valid JSON is read as text. One with nothing to mask comes back byte for byte. Its inner paths follow the outer path, so scope and exceptions reach inside.
3. In free text, the value after a credential name and `=` or `:` is masked: a quoted one to its closing quote, a bare one to the next blank or delimiter. Four ordinary forms are read whole: a scheme and its key (`x-api-key: Token abc`), digits in groups (`4111 1111 1111 1111`), a value in a wrapper or over several lines (`Some("...")`), and a name with terminal colour codes before its `=`. Where the end is unclear, the rest of the line is masked. That covers one level of `\"` quotes, the same quotes written `\u0022` or `\u0027`, and a separator written `%3D`, `%3A`, `%253D` or `%253A`.
4. These are masked with or without a credential name: the bundled key patterns, a password in a URL, `Authorization`, `Bearer` and `Cookie` values, a header quoted in an HTTP client's error, the five [signed URL parameters](#past-the-promise), and, in a command written as one text, passwords given to `mysql`, `sqlcmd` (the new password after `-z` or `-Z` too), `ConvertTo-SecureString`, and `net use` and `net user` where [those two rules](#opt-in-rules) are turned on. So is the value of a flag with a credential name, as in `--password x`, `-Password x` and `-Passw x`, in one text or in a list of arguments.
5. A value that passes a personal data check the caller turned on is masked, an email written with `%40` included.
6. Scrubbing twice under the same settings gives the same bytes as scrubbing once. The second report may differ.
7. No input makes it panic. Time and memory grow in proportion to the input. The report counts finds and never holds a value.

## Past the promise

The five signed URL parameters: `sig`, `signature`, `x-amz-signature`, `x-amz-security-token` and `x-goog-signature`, in any case.

Scrub promises nothing past [those 7 lines](#what-scrub-promises). A password in a list of arguments that no flag names stays, as in `["mysql", "-pSecret"]`, so join the list first. So does one piped into a command, as in `echo Secret | ConvertTo-SecureString`. A quoted one straight before that `|` is masked. In free text, `pass`, `auth` and `token` before a colon are ordinary words when another word stands before them, so `Did not pass: quality` stays. A secret written mid-sentence as `user pass: x` stays too. `API token:`, `access token:` and `auth token:` are names, and their values are masked. A credential name straight after another on one line is read as its value, so in `x-api-key: password: Secret` the `Secret` stays. `scrub_text` reads a `\n` written in raw JSON as part of the line. On the line after an empty `X-Api-Key:`, a name in quotes or with a digit in it, such as `db1_password:`, is read as a value too.

Scrub a text before you cut it. What decides a value may come after it: the `@` that ends a password in a URL, an email's domain, or a name after its value, as in `value=x name=DB_PASSWORD`. There's no limit on how far. Where you must cut first, scrub the text with 4,096 bytes past the cut kept. A value then shows only when what decides it is further past the cut than that.

In Python, `scrub_fields` and a parser you write read a nested dict's keys as JSON writes them, so a number `Enum` key is its number and not its name. `scrub_value` reads a mapping that isn't a `dict` as its `str()`, so pass `dict(m)`.

These tests hold the lines, and `every_label_holds` checks lines 1 to 5 on labelled log records, real ones and `logtriage`'s made-up ones:

- Line 1: `a_named_value_scrubs_the_same_from_every_source`
- Line 2: `a_labelled_record_reads_the_same_in_a_string`
- Line 3: `a_consumers_line_masks_in_text_and_in_a_record`
- Line 4: `gitleaks_parity_over_every_vector`, `text_cases_match_the_corpus`, `a_refused_header_value_masks_whole_with_its_quotes_kept`, `a_flag_names_its_argument_alike_in_a_list_and_a_command_line`, `a_flag_names_the_password_a_client_takes`
- Line 5: `the_production_scrubber_masks_every_card_on_corpus_lines`
- Line 6: `a_second_scrub_changes_nothing`
- Line 7: `no_made_up_text_panics_a_scrub`, `rows_of_one_text_scrub_in_linear_work`, `a_deep_record_of_many_values_scrubs_in_linear_time`

## Which calls run the rules

Every `scrub_*` call runs the rules its `Scrubber` was built with and the layers its policy turns on. `scrub::field::mask_text`, `mask_text_with` and grippo-py's `mask_text` run the Text layer alone, so they mask no key pattern, no `mysql -p`, `sqlcmd -P` or `net` password and no personal data.

## A whole record, in place or as a copy

Two calls take any record scrub reads whole. Both count into the `Report` you pass, adding to what's there.

| Call | Returns |
| --- | --- |
| `scrub_in_place_with(&mut record, ...)` | `true` when it rewrote the record, else `false` |
| `scrub_with(&record, ...)` | `Cow::Borrowed` if unchanged, else a new `Cow::Owned` |

Use the record's own type, not a serialised copy. Raw bytes don't say what format they are, so the newtype says it:

| Record | Features | When unreadable |
| --- | --- | --- |
| `TextBytes(Vec<u8>)` | `scrub` | always reads |
| `serde_json::Value` | `scrub-json` | always reads |
| `parse::Fields` | `scrub`, `parse` | masked |
| `JsonBytes(Vec<u8>)` | `scrub` | masked |
| `XmlBytes(Vec<u8>)` | `scrub`, `xml` | masked |
| `LayeredBytes::new(plan, bytes)` | `scrub`, `parse` | masked |

`LayeredBytes` reads its bytes through a `LayerPlan`. Each record goes through its function in [Record calls](#record-calls), so the bytes and the counts are the same either way. A record of yours whose `Scrub::Error` is `Infallible` takes both calls.

Use `scrub_in_place_with` for a log line written into one buffer, record after record:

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

- A clean line stays where it is, with no copy. The walk keeps its buffers in `ScrubScratch`, so the walk itself allocates nothing. A string holding a JSON escape is still decoded into a new `String`.
- With a find, the line is spliced into the scratch and copied back over your buffer, which keeps its allocation where it's big enough.
- Neither call can fail. A record that doesn't read comes back masked ([A record that doesn't read](#a-record-that-doesnt-read)). A record of your own whose `Scrub::Error` isn't `Infallible` goes through `try_scrub_in_place_with` and `try_scrub_with`.

## What a clean line costs

Most lines hold nothing to mask, so each layer rules a value out before its real work, in place or through `scrub_json_with`. The walk reads raw JSON once. The keyword pass runs only on a value holding the start of a keyword. The text and PII layers read a value only when it holds a byte one of their checks could match.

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
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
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
    span.edgeLabel:empty{display:none}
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

Each layer finds one kind of thing:

| Layer | `Layers` flag | What it finds |
| --- | --- | --- |
| Field | `FIELD` | A credential field name, so the whole value is masked |
| Secret | `SECRET` | The config's rules, gitleaks' by default |
| Text | `TEXT` | Credentials in free text, such as `password=x` |
| PII | `PII` | Personal data: cards, IBANs, emails, phones, national ids |

- The Field layer reads a field name as a credential when it ends in a credential term (`db_password`, `passcode`, `secretAccessKey` or `x-api-key`), or holds `password`, `passwd`, `passphrase`, `pw`, `authorization` or `authorisation` as a whole word, as `password_confirmation` does. A later word that says the name is about the credential, as in `password_min_length`, lifts it. A masked value becomes `[CREDENTIAL_FIELD_REDACTED]`.
- The Secret layer runs one keyword pass over the text, whatever its case: a rule with keywords runs on text that names one, and a rule with none runs on every text. Each rule's regex is ASCII-only, as RE2's is, except that `\s` also reads a space of another script ([Where it differs from gitleaks](#where-it-differs-from-gitleaks)).
- The Text layer finds the value after a credential key (`password=x`, `--password x`, `Authorization: Basic ...`), URL passwords, bearer tokens, signed URL parameters and a header value an HTTP client's error quotes as rejected (`Illegal header value b'...'`). `pass:`, `auth:`, `token:`, `email:` and `phone:` keep their value after an ordinary word. They mask at a line start, after a delimiter, a quote or another pair, joined to a prefix or suffix (`db_pass:`), or after a word that names a credential with it (`API token:`). `pin:` and `otp:` mask after any word, so `Your OTP: 482913` loses its code.
- The PII layer confirms each find with its check. Phone numbers need `scrub-phone`. An email's apostrophe counts, as in `o'brien@example.ie`. A systemd unit such as `user@1000.service` is no email. A region's ids run once it's named ([Regional ids](#regional-ids)).

## Calling the layers

- `scrub_field_with(path, value, ...)` runs all four layers. Use it with the key path when the record has structure, since a credential field name masks the whole value with no regex run. `scrub_text_with` skips the Field layer, because it has no name to test.
- `except_fields(["event_data.TokenElevationType", "audit.*"])` leaves a path alone, exact or everything below a `.*`. A key holding a dot is quoted, `labels["app.kind"]`, as [the parser docs](parse-reference.md#field-names) write it. An exception wins over a credential field name, and what it hides is still counted. An excepted number under a key that anchors a PII check isn't counted. Put a field that legitimately holds credential-like data there, and never filter the output afterwards.
- Turn the Text layer off where it over-masks prose: `auth=basic user=bob` loses `user=bob`.
- With `scrub-json`, `scrub_value_with` scrubs a `serde_json::Value` in place, each scalar with its key path. An array element takes its array's key as its name. With `scrub`, the same rules run over any record ([Structured records](#structured-records)).

The allowlists in a gitleaks config are honoured as gitleaks reads them, for its rules only. A config's global allowlist is written for secrets in source code, so a PII check never reads it. `allow` or `allow_rules` on the policy spares a PII match. The bundled config groups the global `(?i)^(?:true|false|null)$`. gitleaks ships it ungrouped and so spares any value starting `true`, holding `false` or ending `null`.

## Odd input

The Text and PII layers handle these cases:

- A rejected header value goes whole, auth scheme and all, since the error quotes the header's whole value. It runs past `\` escapes to its closing quote, or to the end of its line or JSON string, and the quotes stay. A quote with a letter, a digit or `_` after it doesn't close it. The words before it are `Illegal header value` or `Invalid header value`, Go's `invalid header field value` or `invalid HTTP header value`, or requests' `return character(s) in header value:`. `Illegal header value b'Basic dXNlcg==\nX: 1'` becomes `Illegal header value b'[CREDENTIAL_FIELD_REDACTED]'`.
- Both layers read each invalid UTF-8 sequence as one character, so `password=\xffhunter2` masks the whole value and `pan \xff 4111111111111111` keeps its anchor. Invalid bytes outside a mask come out as they went in. They come out as U+FFFD in a text holding a plane 15 private-use character or over 65,534 invalid sequences.
- A Windows command line quotes its way past a key the Text layer reads as written: `-Pass"word"=x` isn't `password=x` to it. Split the line with `windows::normalized` first, as [masking credentials in a command line](windows.md#masking-credentials-in-a-command-line) shows.

## How a find is confirmed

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
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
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
    span.edgeLabel:empty{display:none}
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
  accDescr: One keyword pass over the text, whatever its case, marks the rules whose keywords appear, and a rule with no keywords is always marked. A marked rule runs its regex. A find an allowlist matches, or one at or under the rule's entropy, is counted and left in the text. Any other find becomes a token.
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

- `TerminalSessionId` and `MetadataHttpTokens` end in a term and hold no credential, so they stay.
- A name past 256 bytes is read by its last 256 for the values under it. A [scope or exception](#scope) key that long matches no field, so a value `except_fields` was to spare masks.
- A trailing `value`, `pem`, `hash`, `data`, `primary` or a version such as `v2` is read past: `api_token_value`, `privateKeyData`, `api_key_v2`.
- A bare `key` or `value` is a credential under a parent with a credential name, as under `client_auth`.
- A term of six letters or more may end a word part-way or take a plural `s`: `PGPASSWORD`, `passwords`. A shorter term's plural can be a count, so `tokens` masks a string but `max_tokens=4096` keeps its number.

A Luhn-valid number, one whose last digit is the Luhn check digit of the rest, counts as a card in one of two cases.

- It's grouped as cards are printed (4-4-4-4, 4-6-5 or 4-6-4).
- A card word sits as a whole word or its plural in the 30 characters before it: `card`, `creditcard`, `cc`, `pan`, `visa`, `mastercard`, `amex`, `ccnum`, `ccno`, `cardno` or `cardnum`. A card word in Chinese, Japanese, Korean or Russian counts anywhere in them or in a key.

An IBAN needs mod 97 and its country's format. The national check some countries add, such as France's RIB key, isn't run. A phone number starts with `+` or the full-width plus U+FF0B, is parsed with no default region, and is kept when libphonenumber calls it valid.

One read of a text's digits says which PII checks have a number in it. Only those run. The email check runs apart, on text holding an `@` or `%`.

In the email pattern `\w` follows regex-syntax, which counts combining marks as word characters where Python's `re` doesn't.

Every structured-record call reads a JSON number for a pattern only under a key that anchors a PII check, such as `card` or `pan`. So `"ts": 1764116553123` keeps its type and `"card": 4111111111111111` becomes `"[CREDIT_CARD_REDACTED]"`. A credential field name redacts any number or bool.

## Regional ids

A national id is a bare digit run, so most 9-digit numbers in a log pass one country's check or another. These checks run only for the regions you name: `ScrubRules::builder().regions(["au"])` in Rust, `regions=["au"]` on `Scrubber` and `ScrubRules` in Python, or `[pii] regions = ["au"]` in a config. An unknown region fails the build and lists the known ones.

Each id needs its check digit and a keyword. The keyword is a whole word or its plural in the 30 characters before the id, as in `TFNs` or `Tax File No`. A key, a pair's name or a kind member holding one works too, as `{"type": "Medicare Card", "number": ...}` does. A keyword inside a longer word, as `abn` in `abnormally`, anchors nothing.

Region `au` has these rules:

| Rule | Written | Keywords | Random pass rate |
| --- | --- | --- | --- |
| `au-abn` | 11 digits, `51 824 753 556` | `abn`, `australian business number` | 1 in 100 |
| `au-acn` | 9 digits, `004 085 616` | `acn`, `australian company number` | 1 in 10 |
| `au-tfn` | 9 digits, `123 456 782`, or 8 | `tfn`, `tfno`, `tax file number`, `tax file no` | 1 in 11, or 1 in 4 at 8 digits |
| `au-medicare` | 10 digits, `2123 45670 1`, or 11 | `medicare` | 1 in 22, or 1 in 25 at 11 digits |

Each check, on the digits:

- `au-abn`: first digit less 1, weights 10,1,3,5,7,9,11,13,15,17,19, sum mod 89 = 0 ([ABR](https://abr.business.gov.au/Help/AbnFormat)), and the first two digits 11 to 99.
- `au-acn`: weights 8 down to 1 on digits 1-8, and (10 - sum mod 10) mod 10 = digit 9.
- `au-tfn`: weights 1,4,3,7,5,8,6,9,10 with sum mod 11 = 0. An 8-digit TFN passes with any of the weights 1,4,3,7,5,8,6,9 or 4,3,7,5,8,6,9,10 or 10,7,8,4,6,3,5,1.
- `au-medicare`: first digit 2 to 6, weights 1,3,7,9,1,3,7,9 on digits 1-8, sum mod 10 = digit 9, and the issue digit (10) and person digit (11) not 0.

The ATO and Services Australia publish no TFN or Medicare algorithm, so those two follow python-stdnum's. The ATO publishes no 8-digit TFN weights and public sources give three, so an 8-digit TFN passes by any of them. No [LogFP](#logfp-log-false-positives) member exempts a regional id, since every id it confirms had its keyword.

## Your own checks

A personal data check is data: an id, how many digits, where a gap may sit, the words near it and its check digit. Add one for a number grippo doesn't know, such as the Dutch citizen service number. It shares the first digit read with the card check.

```rust
use grippo::scrub::{CheckDigit, NumberCheck, RuleConfig, Scrubber};

let mut bsn = NumberCheck::default();
bsn.id = "nl-bsn".to_owned();
bsn.digits = vec![9];
bsn.gaps = vec![4, 6];
bsn.separators = " .".to_owned();
bsn.words = vec!["bsn".to_owned(), "burger service nummer".to_owned()];
bsn.check = CheckDigit::Weighted {
    weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 10],
    modulus: 11,
    remainder: 0,
};

let mut config = RuleConfig::bundled()?;
config.add_check(bsn)?;
let scrubber = Scrubber::new(&config)?;
let out = scrubber.scrub_text(b"order 111222333, BSN 1112.22.333").unwrap();
assert_eq!(out, b"order 111222333, BSN [NL_BSN_REDACTED]");
# Ok::<(), grippo::scrub::ScrubError>(())
```

The same check in a config file. In Python, `Scrubber(BUNDLED_CONFIG + extra)` takes this text as `extra`:

```toml
[[pii.add]]
id = "nl-bsn"
digits = [9]
gaps = [4, 6]
separators = " ."
words = ["bsn", "burger service nummer"]
check = { weighted = { weights = [9, 8, 7, 6, 5, 4, 3, 2, 10], modulus = 11 } }
```

- `digits` lists each length the number may have, from 1 to 19 digits. `gaps` counts the digits before each place a single separator may sit, and `separators` is any of a blank, a tab, `-`, `.` and `_`, a blank when not set.
- `words` are read as [a regional id's](#regional-ids) are, in the 30 characters before the number or in its key. They hold ASCII letters and single blanks, 26 characters at most, and a blank may be missing in the text. A word that is a credential name too, such as `ssn`, has the field and text layers mask first.
- `check` is `luhn`, `mod97` (ISO 7064 mod 97-10) or `weighted`: each digit times its weight, summed, modulo `modulus`, is `remainder`, 0 when not set. Write a weight of -1 as the modulus less 1, as the BSN's 10 is above. In Rust `CheckDigit::Own` takes a function over the digits. It runs on every number of that length, so keep it to a sum.
- A check with no check digit needs `words`, or it would mask every number of its length. One with a check digit and no words masks each number that passes, 1 in 11 of any 9 digits here.
- `add_check` fails with `ScrubError::Taken` when a rule or a check has the id. `replace_check`, or `[[pii.replace]]`, puts a check in the place of the one with its id and fails with `ScrubError::Missing` when there is none. A replaced regional check runs without its region.
- Checks run in order: grippo's, then those added, in the order added. A replaced one keeps its place. Where two take overlapping text, the earlier in the order wins, whichever is longer.
- One build runs up to 32 checks, grippo's included, and fails past that with `ScrubError::TooManyPiiChecks`.
- No [LogFP](#logfp-log-false-positives) member exempts a check of your own. What a mask writes is always grippo's token.

`RuleConfig::add_rule` and `replace_rule` do the same for a secret rule by its id. An allowlist joins one of grippo's rules without a copy of the rule: `rules.policy().allow_rules(["github-pat"], allowlist)`.

## LogFP: log false positives

LogFP lists values common in logs that a check would take for PII or a secret. A policy leaves each member but `DigitColumns` alone by default, and counts one a check had confirmed as `log_fp`. `log_fp([LogFp::SshAlgo])` opts into one, so `chacha20-poly1305@openssh.com` masks as an email, and `log_fp(LogFp::ALL)` opts into all.

`Epoch`, `EpochMs`, `EpochUs`, `EpochNs`, `UuidTail`, `Int64` and `Date8` change nothing, opted into or not: with no card word near, the card check takes only a number grouped 4-4-4-4, 4-6-5 or 4-6-4, which none of theirs is, and a card word beats every member.

`DigitColumns` is checked by default, because a row's widths can't prove a card in it isn't one. `skip_log_fp([LogFp::DigitColumns])` leaves it. The later of two calls naming a member wins. grippo-py takes `log_fp=["ssh_algo"]`, `log_fp="all"` and `skip_log_fp=["digit_columns"]`.

Sensitive context beats every member, Epoch included. `card=1748503543012` masks, though a bare `1748503543012` reads as `epoch_ms`.

A key or a word that anchors the check is that context, and a value under or after one is checked whatever it looks like.

An exemption also needs no sensitive word anywhere in its unit. A sensitive word is a word or name that anchors the check, or a credential's name at any word of any name or of up to 4 names on one line, as in `password_sha256` and `client:key_hash`. A key past 256 bytes counts as holding one. The unit is one of these:

- the whole text a call scrubs
- a record's every name, value and namespace URI
- a field's path and value
- an argument and its flag

Text that looks like a token counts as any other, and a record's names are checked with no exemption.

The tokens a call writes are in its unit too. A value left is held until the call ends. It's masked if a token names a credential, as `[CREDIT_CARD_REDACTED]` and `[AWS_ACCESS_TOKEN_REDACTED]` do, or holds a word that anchors its check. A second scrub reads those tokens, so it changes nothing.

## LogFP members

Epoch numbers come first. A timestamp passes a weak checksum often, so 1 in 10 millisecond timestamps passes Luhn. A number written with spaces, dashes or dots is checked either way.

The estimate is the share of the member's values that pass the check's own test, which is Luhn for a card. It isn't the share masked, since a card needs [a card word or a card's grouping](#logfp-log-false-positives) too. `-` means no check reads that member's values.

| Member | Name | Default | Check | Estimate |
| --- | --- | --- | --- | ---: |
| `Epoch` | `epoch` | left | - | 0.00 |
| `EpochMs` | `epoch_ms` | left | card | 0.10 |
| `EpochUs` | `epoch_us` | left | card | 0.10 |
| `EpochNs` | `epoch_ns` | left | card | 0.10 |
| `Digest` | `digest` | left | the rule that opts in | ? |
| `SshAlgo` | `ssh_algo` | left | email | 1.00 |
| `DigitColumns` | `digit_columns` | checked | card | 0.10 |
| `UuidTail` | `uuid_tail` | left | card | 0.10 |
| `Int64` | `int64` | left | card | 0.10 |
| `WinSid` | `win_sid` | left | card | 0.10 |
| `Date8` | `date8` | left | - | 0.00 |

`Digest` follows the entropy gate of the rule that opts in, so it has no fixed estimate.

## What each LogFP member matches

The four epoch members are bare digit runs. `EpochNs` is [OTLP](formats.md)'s `timeUnixNano`:

| Member | Digits | Range |
| --- | ---: | --- |
| `Epoch` | 10 | at least 1e9, below 2e9 |
| `EpochMs` | 13 | at least 1e12, below 2e12 |
| `EpochUs` | 16 | at least 1e15, below 2e15 |
| `EpochNs` | 19 | at least 1e18, below 2e18 |

The others:

- `SshAlgo` is a token that is exactly one of the `name@domain` SSH algorithm and extension names OpenSSH, libssh and LSH use, as `chacha20-poly1305@openssh.com`. IANA's standard names have no `@`, so none is an address. A mailbox at the same domain is checked.
- `DigitColumns` is a card inside a row of six or more digit columns of one width, with no card word before it, as in `Fan speeds ( 3000 ... )`.
- `UuidTail` is a GUID whose last two groups are digits.
- `Int64` is 17 to 19 digits that fit a signed 64-bit integer. It's an HDFS block id after `blk_` or `blk_-`, or a bare one outside the epoch ranges under a name holding `id`, `ids`, `count`, `counter`, `bytes`, `size`, `offset`, `seq`, `sequence` or `total`. It needs its own evidence, a `blk_` or a counting name, because no context is no proof.
- `WinSid` is `S-1-` and an authority followed by 1 to 15 sub-authorities. The card check takes only `S-1-5-21-4111-1111-1111-1111` and the like.
- `Date8` is a bare `YYYYMMDD`, 1990 to 2039.

`Digest` is hex of the length a field name gives, or a labelled hash.

- A name part gives the length: `md5` 32, `sha1` 40, `sha256` 64, `sha384` 96 and `sha512` 128, each with or without `sum`. `hash`, `sha`, `digest`, `checksum`, `fingerprint` and `thumbprint` give 32, 40 or 64.
- A label gives it too: 32 hex right after `MD5:`, or 64 hex or OpenSSH's 43 base64 right after `SHA256:`. Any key before it is named so too.
- The name is the rule's whole key, blanks and all. A name holding any other word but one naming what was hashed, such as `file`, `content` or `key`, is no digest, as `api_hash` and `API Hash` aren't.
- It applies to a rule that sets `logFpDigest`: the bundled `generic-api-key`, or a custom rule that opts in.

Each exemption skips only a value that reads as the log artefact itself. A card printed with its expiry and CVV in one run, `4111 1111 1111 1111 1227 123`, is no row of one width, so it's checked by default. So is a key beside a `checksum` field.

A member reads the whole token, set apart by a blank, a quote, a bracket, `\`, `=`, `:`, `,`, `;` or `|`, so `1748503543012.5` is none. A GUID has 8-4-4-4-12 hex digits, a SID follows MS-DTYP 2.4.2.1 and a row has one kind of gap. A name in text anchors a check as a key does, so `creditCardNumber` counts.

## Structured records

A record's structure adds these rules to `scrub_field_with`, the same for every source:

- A number or bool is redacted under a credential field name, or by a PII check under a key that anchors one, as `"card": 4111111111111111` is. A parser's `Hint::Int`, `Float` or `Bool` field is a number or bool when its text reads as one, so 16 Luhn-valid digits from an `Int` field stay a number under any other key, as they do in JSON.
- A list or object under a credential field name goes whole, as one token.
- A value under a credential name masks at any depth, however many keys sit between. `credentials.db.current` is masked, and `only_fields(["password.*"])` still masks inside a `password` above the scope. A scope below the name applies as written, so `only_fields(["password.a"])` masks `a` alone.
- A value that is a scheme and a credential, `Basic dXNlcjpwYXNz` or `Bearer ...`, masks under any name or none, as a URL's `user:pw@` password does.
- An exception below a credential list or object opens it. `except_fields(["password.b"])` keeps `b` and masks every other value inside. An exact exception on the list or object itself lifts its credential masking for what's inside, and each field inside still gets the name and text rules of its own.
- A string that is one whole JSON object or array is read as one, through 2 such strings. Every rule here applies inside, and `fields.message.token` names the `token` inside `message`. Its other bytes stay as they were. An exception on the string's exact path keeps it whole. One that isn't valid JSON is text, as is a third string, or any string given to `scrub_field_with`.
- An exception on a list's path covers its items, a flag and its argument included, because a list element adds no key.
- Every value under a key holding the word `headers` masks by default, as `request_headers` and `HTTPHeaders` do. That covers a member keyed by the header whatever the header's name ends in, a `[name, value]` item, and a `{"name": "Host", "value": ...}` member.
  - An item's `name`, `key`, `field` or `header` member holds the header's name and stays. That includes `header` followed by `Name`, as in `headerName`.
  - `except_fields(["<path>.headers.Host"])` keeps the Host header's value, `<path>` being where the `headers` list sits in the record.
  - The header name is matched as the record writes it, so `headers.host` doesn't keep `Host`.

## Record calls

Each call scrubs one kind of record by those rules.

| Call | Feature | Record |
| --- | --- | --- |
| `scrub_value_with(&mut value, ...)` | `scrub-json` | `serde_json::Value` |
| `scrub_json_with(bytes, ...)` | `scrub` | Raw JSON |
| `scrub_fields_with(&mut fields, ...)` | `scrub`, `parse` | `parse::Fields` |
| `scrub_xml_with(bytes, ...)` | `scrub`, `xml` | Raw XML |
| `scrub_layered_with(plan, bytes, ...)` | `scrub`, `parse` | Raw bytes read through `record::LayerPlan` |
| `scrub_record_with(record, ..., masked)` | `scrub` | Any `record::Walk` |

What each call gives back:

- `scrub_value_with` changes the value in place and gives `true` when anything changed. A key holding a secret becomes the mask, and any other a layer changes is what it writes ([Names](#names)).
- `scrub_json_with` gives `None` when nothing changed. Otherwise it gives the record with each replaced value written as a JSON string at its place and every other byte as it was.
- `scrub_fields_with` changes the fields in place and gives `true` when anything changed. A replaced value becomes a `Hint::Text` field, a list or object under a credential name becomes one field under that name, and a value inside a `Hint::Json` field is replaced in its JSON.
- `scrub_xml_with` gives `None` when nothing changed. Otherwise it gives the document with each replaced value written as escaped text at its place and every other byte as it was. An element with child elements under a credential name keeps its name and namespace declarations, and the token is its only content.
- `scrub_layered_with` gives `None` when nothing changed. Otherwise it gives the record with each layer's replaced values written into it, and each layer written back into the one holding it, innermost first, in that layer's escaping. It scrubs a value inside a layer under its full path, `doc.Event.password`.
- `scrub_record_with` hands `masked` each replaced value's `At` and new bytes, a key's place before its value's, in document order, to write back however the source needs. It's called only once every value has read.

A number's text is read as `serde_json` writes it, so `1.5e3` and `1500.0` are the same value. A list or object is hashed as canonical JSON written from its walk, an object's members in key order, so its token is the same from a `Value`, raw JSON, fields and XML. Raw bytes skip the value tree.

## Layered and walked records

- `scrub_layered_with` writes a value its layer can't hold with a token's brackets, such as a syslog hostname or tag, with every `[` and `]` dropped, as `EMAIL_REDACTED`. The other values keep theirs.
- A parser's layer that doesn't parse back as written fails closed either way ([record layers](record-layers.md#layers)). So does a find inside a decoded layer, which would need its bytes encoded again.
- `scrub_record_with` gives `Miss::Malformed`, with `masked` never called and nothing counted, for a record that doesn't walk, doesn't `read_whole()` or holds a value that can't be read. The record isn't scrubbed, so mask it rather than pass it on.

`scrub_record_with` is where another format plugs in. XML does. An element's local name is its key and an attribute's is `@name`, so `<password>` and `secret="..."` mask as the JSON keys `password` and `@secret` do. Text and attributes are scrubbed as strings, since XML has no numbers.

An element's attributes are members of it, so `<add key="password" value="x"/>` masks as `{"@key": "password", "@value": "x"}` does. Its text is read under its name attribute too, so `<property name="password">x</property>` masks. Both keep their own path, and an exception takes either the path or the name.

`scrub_xml_with` keys a Windows event's `Data` by its `Name`, so its path is `Event.EventData.Password` to a scope too. That holds under `Event.EventData`, under a root `EventData` and as the root. For other elements give the record keyed rules, `Xml::new(doc).with_keyed(&[Keyed::new("Event.EventData.Data", "Name")])`. That element is then the key `Password`: `scrub_record_with` masks it as it masks `{"Password":"x"}`, and `splice_text` writes the edits back ([xml.md](xml.md#as-a-record)).

## What a value is read under

`scrub_field_with` reads a value alone. It reads it again with a second set of rules when the path holds the keyword of a rule whose match can hold `=` or a blank, or may leave its keyword out. That second read follows the path's keys joined by `_`, as `api_hash=...`, and as `api hash: ...` when the value opens with a key and a separator. So `{"api": {"hash": ...}}` reads as `api_hash=...` does.

Where more than 24 bytes run from the keyword, the word holding it stands for the path, and every rule keyed anywhere in the path reads it. A path is its last keys, back to the one that reaches 512 bytes. Each read is scanned on its own, and what one masks is masked whatever another left. So `{"token_note": "api_hash=..."}` masks the value though `token_note=` reads as an allowlisted find. A digest's `MD5:` or `SHA256:` prefix ends no read, so `api_hash=SHA256:...` masks.

`scrub_argument_with` reads an argument after its flag the same way. The flag names it for the PII checks as a key does, so `--card-number 4111111111111111` masks.

- The PII checks read every key of those 512 bytes, so `{"card": {"number": ...}}` is a card as `{"card": ...}` is. An id or count word counts only in the last key.
- A member that names its object's kind sets an anchor word it holds above every other member. The key is `type`, `kind`, `object`, `method`, `brand`, `scheme`, `class` or `category`, or ends in one. `{"payment_method": "card", "number": ...}` masks the number.
- An object whose `kind` is `Secret`, as a Kubernetes Secret is, has every member of its `data` and `stringData` masked, keys kept, whatever the credential terms. Only an exception on the member's own path keeps it. `metadata`, `type` and a ConfigMap's `data` stay as they are.
- A key ending in `Label` names the sibling keyed as the rest of it, so CEF's `cs1Label=Password cs1=...` masks `cs1`. A value both a label and a pair's name name masks when either is a credential.

## Pairs and lists

A key ending in `name`, `key`, `field` or `header` names a pair's value. A key ending in `value`, `values` or `val` holds it, in any case, as `ParameterKey` and `ParameterValue` do.

- An object of one of each reads the value under the name, so `{"name": "DB_PASSWORD", "value": ...}` masks as `{"DB_PASSWORD": ...}` does.
- With more of either, every value reads under the first name that is a credential.
- With no credential name, a lone `value` still reads under a lone `name`, so `{"name": "card", "displayName": "Visa", "value": ...}` is a card.
- A list item `[name, value]` reads its value under the name too, so `[["api_hash", h]]` masks.
- With no name, a kind member such as `type` or `kind` naming a credential names every value, so `{"type": "password", "value": ...}` masks.

In text, only `name`, `key`, `field` or `header` with `value` or `val` straight before or after it is read, as in `{"name":"DB_PASSWORD","value":"x"}`. With no quotes and a colon it's read only with the name on the line before, as YAML writes `- name: DB_PASSWORD` over `value: x`. A map on the lines under `value:` isn't read.

In a list, an item reads the item after it under its name as `scrub_argument_with` reads a flag, so `["mysql", "--db", "password", s]` masks `s`. A bare word names the next item only in a list holding a flag such as `--db` or a switch with its value such as `--token=abc`, so a list of field names such as `["password", "username", "email"]` names none. A list of two is a name and its value where it's an item of a list, the record itself or the whole of a string, and `{"list": ["password", s]}` leaves `s`.

In a list running curl, the `user:password` after `-u`, `--user`, `-U` or `--proxy-user`, or glued to `-u` or `-U`, masks its password alone, whatever the credential terms. The curl may sit after `env`, `sudo` or another wrapper within the list's first 8 items. `scrub_argument_with` masks it after those flags from any program.

- Two `-U` parameters PowerShell's `curl` alias takes stay, only with the value that is not a password: `-Uri:` with a `scheme://` start and `-UseBasicParsing:` with `$true` or `$false`.
- Any other `-u...:` item is curl's `-u` and masks, so `-uri:hunter2` is user `ri` with password `hunter2`. `-UserAgent:` and `-UnixSocket:` mask whatever their value.

`scrub_text_with` reads a flag with the next string of a JSON list, so `{"argv":["mysql","--password","x"]}` masks `x`, and none of the other pairs. Scrub through the record path once a parser has named the fields.

## A record that doesn't read

A record a scrub can't read, or can't write back, fails closed. Every call but `scrub_record_with` and the `try_` calls gives it back masked and never as it came. `scrub_record_with` returns `Miss::Malformed` with nothing masked or counted. The `try_` calls return the record's `Scrub::Error` and count nothing, and the record may be part-edited. Mask the record yourself rather than pass it on. Each mask counts as `malformed` on the credential-field row, at least one for every rejected record. Under `Redaction::Observe` the count is made and the record is left alone.

- Raw JSON comes back as JSON of the same kind, with `M` the mask.
  - Where its brackets, commas and colons hold, as in a record with a lone surrogate or with two names that mask alike, they stay. Every name and value is masked, and each name after the first is numbered: `{"M":"M","M_2":"M"}`.
  - Anything else becomes `{"M":"M"}`, `["M"]` or `"M"`, by the byte it starts with.
- A walk reads UTF-8 well-formed XML. Other raw XML, or XML with an element or attribute name that masks, becomes `<redacted>M</redacted>`.
- A layered record is masked whole in these cases:
  - its first hop doesn't read it
  - a layer opens and its values don't walk
  - a field hop's path holds a second value
  - a layer can't be written back
- A masked layered record is masked as raw JSON or XML is when its first layer read it as one. It's the mask alone when a parser read it or nothing did.
- Fields that don't walk, a name nested past 64 keys, or a `Hint::Json` value that doesn't parse have every value replaced by the mask as `Hint::Text`, one count each. A name holding a secret becomes the mask, and a key a layer changes is what it writes. A parser's layer holding such a value masks its layered record whole.

## A layer a format rejects

- A layer that a format names and that format then refuses is malformed too, and masks its record whole. Syslog's hint names a body that starts `CEF:`, and CEF's own `CEF:` marker names a field, read as bytes so a field that isn't UTF-8 is named too. A scope of `cef`, or below it, doesn't let such a value through.
- A layer nothing names, whose formats all refuse it, isn't malformed. The hop's `raw` fallback reads it as the plain value it is, and the text layers scrub it. Through `syslog > cef`, CEF refuses the body of nearly every syslog line in the corpus, and failing closed would mask each of them whole.

## Names

Every layer reads every name a record holds outside its values, within the [scope](#scope) and exceptions, and counts finds as a value's.

- The text and PII layers mask in place a name a record can write text in. That's a JSON key in raw JSON, a `serde_json::Value`, a JSON layer or a `Hint::Json` field, a key of a field's name, and the attribute a keyed rule names an XML element by. `{"alice@example.com":{"ms":3}}` comes back as `{"[EMAIL_REDACTED]":{"ms":3}}`.
- A field's name is read a key at a time, as the record reads it. A parser quotes a key holding a dot, `["alice@example.com"]`, so an address there is one key. An RFC 5424 name such as `structured_data.exampleSDID@32473.iut` holds none. An XML name or instruction target is read whole, dots and all.
- A name no write-back can hold text in fails its record closed when those layers change it. That's an XML element's or attribute's name or namespace prefix, an instruction's target, and a parser's field name inside a layered record. So does a namespace declaration's URI, read decoded, and a keyed element's key a layer walked past.
- A name holding a secret fails its record closed wherever it's read, and so does a namespace URI holding one. Each name is read on its own, so no match runs across two. A field's name is read whole and a key at a time, each key unquoted and unescaped, so a rule anchored on one key matches it. A `serde_json::Value` has the key renamed to the mask instead, one malformed count each.
- A name in JSON a string holds is masked in place, one holding a secret included. Two that then read alike stay.
- Two names of one object that would read alike fail the record closed. That's two addresses under `Mask`, a secret key beside the mask, or a masked key beside one that reads as it.
  - Fields compare their names a key at a time, so `["alice@example.com"].id` and `["bob@example.org"].status` fail closed. So do `["alice@example.com"]` and `["bob@example.org"].x`, a value and an object.
  - A `serde_json::Value` fails closed as its JSON does. Names alike before stay alike, and `Hash` keeps two addresses apart.
- A name below a list or object replaced whole goes with it, unread. The mask is never read as a secret, nor a token in a name as a word of it, so a scrubbed record scrubs again unchanged.

## Encoded command lines

A PowerShell `-EncodedCommand` holds its script as base64 of UTF-16LE, so no rule sees a secret in it. Decode the payload with `base64`, then `utf16le` ([text decoders](decoders.md#text-decoders)), and give the script to `scrub_text_with`. A key in it is redacted, and a lone surrogate set to break the decode doesn't hide the key after it, since it reads as U+FFFD.

AWS's documented example key, `AKIAIOSFODNN7EXAMPLE`, stays in the text. gitleaks' `aws-access-token` rule lists it as a false positive.

## Scope

`only_fields(["cef"])` scrubs those paths and everything below them, and nothing else. A layer sits at its mount, so `cef` after `syslog > cef` scopes the scrub to the CEF layer, and `doc` after `ndjson > field("doc"):xml` to the XML in `doc`. Paths are written as `except_fields` writes them, so `cef.*` scopes the fields below `cef` and not `cef` itself.

To scrub one layer of a nested record, scope it with `only_fields` at the layer's mount. Never open the layer and scrub it yourself.

- No scope scrubs every layer.
- A value outside the scope is left as it was and isn't counted. A list or object above a scoped path isn't masked whole under a credential name, and its members are walked.
- An exception inside the scope still wins. `only_fields(["doc"]).except_fields(["doc.Event.n"])` leaves `n` alone and counts it as `excepted_field`.
- A [name](#names) is read only where its value would be, so a key outside the scope or under an exception is left as it was and fails nothing. So is a key an exception's path goes through, as the address is in `except_fields(['["a@example.com"].id'])`.
- A keyed element's key a layer walked past has no path of its own, so it's read whatever the scope.
- `scrub_field_with` honours the scope. `scrub_text_with` has no path, so a scope doesn't reach it.
- A malformed scope path is skipped and listed in `skipped()`, or fails a `Strict` build, as a malformed exception does.
- A key matches a scope or an exception only as written, so one in another Unicode normal form matches neither.

## Rules and policies

A `Scrubber` is compiled rules plus a policy, and the rules are the cost. Compile them once as `ScrubRules` and build a policy for each way you scrub. Never build a second `Scrubber` to change a credential term or to observe, since that compiles the regexes again.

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
- A policy holds the rest: the layers to run, `credential_terms`, `except_fields`, `only_fields`, `redaction` and its hash key, `allow` and `allow_rules`, `observe_rules`, `observe_all` and `allow_marker`. Building one compiles no detection rule, only the regexes of its allowlists.
- A policy runs the layers the rules compiled or fewer, and asking for another is `ScrubError::LayersNotCompiled`. It can't drop one compiled rule, because the keyword set would still run. Leave a rule out with `without_rules` when you compile.
- Scratch and report belong to the rules, so one pair serves every policy over them. A pair from other rules is replaced on first use.
- A policy starts from the rules' `strictness`, so rules built `Strict` reject a bad field path in the policy too. Set the policy's own to override it.
- `Scrubber::new(&config)` and `Scrubber::bundled()` are the default policy over freshly compiled rules.

## Rules by id

`without_rules`, `observe_rules` and `allow_rules` take rule ids. An id is a config rule such as `github-pat`, a PII check from `PII_RULES` such as `email`, or `FIELD_RULE`. `only_rules` takes config rule ids and builds just those, leaving the PII and field layers as they are.

- A list fails at the level that names it, with `ScrubError::UnknownRules` naming each id no rule has and the list it came from. `only_rules` and `without_rules` fail when the rules compile, and `allow_rules` and `observe_rules` when the policy builds. A misspelt `observe_rules` id can't leave its rule redacting.
- A rule the layers or `keep` leave out is still known, and so is a path-gated rule the build skips.
- `FIELD_RULE` takes no allowlist, so `allow_rules` naming it is `ScrubError::FieldRuleAllowlist`.
- `known_rules(&config)` lists every id a build from that config accepts, with its layer, and reads no regex. Check a config's ids with it instead of a throwaway build.
- `Scrubber::rules()` lists the rules a built scrubber runs, and `ScrubRules::rules()` the rules compiled. A rule left out by id, by a skip or by the layers isn't in either. `FIELD_RULE` shows under both `field` and `text`.
- `Scrubber::skipped()` gives each `Skipped` a `target`, `SkipTarget::Rule(id)` or `SkipTarget::FieldPath(path)`. `ScrubRules::skipped()` lists the rules alone.

## Command rules in the bundled set

These bundled rules of grippo's read a command's words through the `[rules.command]` table the opt-in rules below use, with `glued` and `next` flags.

- `grippo-mysql-password-flag` masks the password `mysql`, `mysqldump` and `mariadb` take straight after `-p` or `--password=`. `mysql -P 3306 -u root -phunter2 db` masks `hunter2` and keeps the port. `-p'two words'` masks through its closing quote. A bare `-p` prompts and masks nothing.
- `grippo-sqlcmd-password-flag` masks what `sqlcmd` and `bcp` take after `-P`, `-z` or `-Z` (`sqlcmd`'s new password), glued or as the next argument. An empty `""` is no password, and `-p` prints statistics.

Each password flag in a command masks, so `mysql -pold -pnew` masks both. An empty `""` or `''` glued to a flag is no password, so a later flag still masks.

## Opt-in rules

These rules aren't in the bundled set. `RuleSpec::opt_in(id)` returns one by id to push onto a config's `rules`, `BUNDLED` or your own, and it runs under its id as any rule does. The TOML below is the same rule, to append to a config file's `[[rules]]`. [The command table](#the-command-table) explains the `[rules.command]` keys.

`windows-net-use-password` masks the password `net use` takes after its share or its `/user:` (or `/u:`) switch, quoted or bare, in a command line, a script block or a JSON string holding either.

- A drive such as `x:` after the switch is skipped, and `net use /user:bob x: p4ss` masks `p4ss`. After a share, a word that looks like a drive is the password.
- An `http://` or `https://` target is a share, so `net use /user:bob https://host/dav p4ss` masks `p4ss`.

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

## The command table

The two `net` rules read the command's words instead of matching a regex, through a `[rules.command]` table.

- `programs` names the commands, with or without `.exe`, at any path, in any case.
- `argument = n` masks the nth argument after `subcommand`, switches not counted.
- `afterUnc = true` masks the argument after the first `\\host\share`, or after one of the `afterSwitch` switches when no share comes first.
- `glued` masks the rest of each argument starting with one of its flags, and `next` the argument after each one. Each flag is written with its dashes and compared with case.
- A rule with flags may leave `subcommand` empty and reads them anywhere after the program. A rule takes one of `argument`, `afterUnc` and flags.

The first word that starts with `\\`, `http:` or `https:` is the share, so `net use /user:bob \\srv\share p4ss` masks `p4ss`. A password written like a switch stays, as does one like that first share, or like a drive with no share before it.

A switch, `*`, an empty `""` or `''`, `&&` and a redirect such as `2>nul` are no password. A `*` or `""` after a share reads on to the password after it.

## How a command line is read

The log doesn't say which shell ran a command, so no shell's quoting is followed. Where a password's end is unclear, the rest of the command masks.

- A digit or an escaped `\n`, `\r` or `\t` before a program name doesn't hide it, as in `00035net use` and `\r\nnet use`. A letter does, so `dotnet use` starts no command.
- A command ends at its line's end, at the close of the string it's in, at an XML element's `</`, or where the next command starts. A flag straight after that close goes on with it, so `cmd="mysql -h db" -p5432` masks `5432`. A `^`, a backtick or a `\` after a blank carries it on to the next line. In a JSON line scrubbed as text, a `\n` is a blank and ends nothing.
- `;`, `&` or `|` ends it at a word's start or end, and straight after a flag's password or a closing quote. One in a `$(...)`, or in a quote that closes later, ends nothing.
- A flag inside a quoted argument counts only after a program's name in the same quotes, so `mysql -e "select total -paid from x"` stays and `mysql -e "mysql -pa1b2" -pc3d4` masks both passwords. Every flag counts where the quote's close is unclear, as after a path such as `"C:\sql\"`.
- An apostrophe straight after a letter or a digit opens no quoted argument, so `mysql -u O'Brien -phunter2 -e 'x y'` masks `hunter2`.

## Where a password ends

- A bare password runs to the next blank, or to a `>`, `<`, `|` or `&` outside quotes with no `^`, backtick or `\` before it, so `p@ss&echo done` masks `p@ss`. An `&` or `|` straight after a `glued` flag starts the password. A `'` in one holds blanks where another closes it, so `mysql -phunter' 2x' db` masks `hunter' 2x'`. The `'` closing a string around the command masks with it.
- An XML reference, by name or number, quotes or starts the next command as its character does, so `&quot;p4 ss&quot;` masks whole. Inside a bare password it's data, so `p@ss&amp;dir` masks whole too.
- A quoted one runs to the next quote like the one that opened it. A letter, a digit or the same quote straight after that makes the end unclear, as in `'it''s ok'`.
- A quote straight after a flag, with a letter or a digit after it, is the password's own, so `mysql -e "mysql -p"hunter2" db"` masks `"hunter2"`.
- A `*` with a `;`, `&`, `|` or `>` straight after ends the command. After an odd run of `^`, backticks or `\` a separator ends nothing. The `&` of `&>` and `2>&1` ends nothing. A `;` ending a flag's password stays in the text.
- A token a scrub wrote, `[<RULE>_REDACTED]` or `[<RULE>_<32 hex>]` with an upper-case stem, bare or in quotes, is no password, so a scrubbed line scrubs to itself. `[MY_PASS]` and `[a_b]` are passwords.

## Where a text value ends

`[MASK]` below is the rule's token.

- A value ends where its pair does: at a `,` or `;` before the next key, so `Server=db;Password=x;Database=app` keeps `;Database=app`. It's also at a `)` or `]` closing what the pair sits in, and at the `"` closing a string the pair sits in, so `{"env":"PGPASSWORD=x","n":1}` stays JSON. A `,` or `;` with no key after it carries the value on.
- A `[` or `{` value runs to its balanced close, past spaces, line breaks and the brackets in its strings. So `{"password": ["x", "y"]}`, `password: {current: x}` and a pretty-printed list mask whole. Its mask takes the key's quotes, so `{"password":["x"]}` becomes `{"password":"[MASK]"}`, the token the field path writes.
  - One that doesn't close within 4,096 bytes masks to the close of the string holding it, else to the end of its line.
  - Outside a string, one whose first line ends in `,`, `[` or `{` goes on over the lines after it. It's read to its close however long, and masked to the end of the text when it doesn't close.
- Where the end is unsure, more is masked. A bracket or quote the value opens, and a character after `\`, end nothing, so `f(password=ab(c)d)` masks `ab(c)d`. The one exception is a `\"` closing a `\"` string the pair sits in, as in `msg=\"bad password: x\"` inside a JSON string.
- Finding where values end may read 16 times the text's length plus 4,096 bytes. Past that limit, a command's value masks to the end of its line, and the first pair's to the end of the text.
- After `:`, a `,` before white space ends a value its brackets keep open, so `pin: x[1, 2]` keeps `, 2]`. A value a `[` opens masks to its close, so `credentials: [Cred(user=x, source=null)]` masks whole. The next key may be in any script, quoted, or before any spelling of `:` or `=`.
- A quote straight after `password:` or `password=` that closes the key's own string, as in `msg="password:" a="x"`, leaves the key no value. After a blank, as in `msg="password: " a="x"`, the end is unclear and the value masks to the end of its line. So does a quote after two or more backslashes, as Python's `repr` writes JSON held in JSON.

## What stays beside a text value

- A closed `"` or `'` stays around the mask: `password="x"` becomes `password="[MASK]"`. A custom mask is escaped for the quotes it sits in.
- A credential pair's value that is exactly a boolean literal holds one bit and stays. The literals are `true`, `false`, `yes`, `no`, `on`, `off`, `0` and `1`, in any case, quoted or bare, so `TrustServerCertificate=no` and `password=yes` are left. A structured field under a credential name is still masked.
- `password=` ending its line takes an indented value on the next one, unless a name starts it, as in `user=bob`. A list on lines indented under `password:` masks whole.
- Free text masks every `PWD=` value, sudo's working directory in `TTY=pts/0 ; PWD=/app ; USER=root` included.
- A terminal code cut short, such as `ESC[31` without its `m`, takes the next letter as its end, so a secret straight after one may stay, as in `ESC[31password=hunter2`.
- A private key cut before its END line masks with a log line's own start before each line, unless that start is over 80 characters or holds a backslash, as `[C:\app] ` does. After such a start, a last line under 64 characters masks where it ends in `=` or the text ends there, a line end after it included. One under 12 can stay without a `=`.

## Text, names and repeat scrubs

- Scrubbing text that is already scrubbed changes nothing and returns `None`. A value that is the mask is left alone, whichever pass wrote it. That holds bare, in one pair of quotes or in `\"` quotes. It holds too where punctuation follows the mask up to a space or the next pair, as in `auth: [MASK]: unknown user`. A mask followed by more of a value, as in `[MASK]x` or `[MASK]!x`, starts a longer value, which is masked whole.
- Text spelled as a token is text, so `[CREDIT_CARD_REDACTED] 4111111111111111` is a card. A token's words anchor at full length, so a PII check that read a line before a token was written runs again. Its third rerun masks every candidate it confirms.

Text in other scripts and odd characters:

- A credential name's letters and digits are those of any script, in a structured field and in a key in free text alike.
- A key and its value, or an authorization scheme and its credentials, may be set apart by any blank (U+00A0, U+202F, U+3000 and the rest) but never by a line break. Groups of digits run on across a blank and any script's digits.
- A value in typographic quotes is masked whole on its line, quotes and all. The quotes are U+201C and U+201D, U+2018 and U+2019, U+201E, and the guillemets U+00AB and U+00BB.
- The PII layer reads digits of any script and any space separator, so a card in full-width or Arabic-Indic digits is a card as `4111 1111 1111 1111` is.
- A credential name matches in the letters it's written in. A lookalike letter, a full-width form or an accent spells another name, so add a name in your own language through `credential_terms`.
- A keyword and the text it gates are lower-cased the same way, a character at a time, so a keyword with an accented or Cyrillic letter gates the upper-case text it names.

## Keys in free text

- A key is read as a field name is. `user[password]=x`, `user%5Bpassword%5D=x` and `[password] => x` compare the last bracketed name, and `password[]=x` the name before the brackets. Where the last name isn't a credential the whole key is compared, so `user[password][confirm]=x` masks.
- Syslog's `sshd[812]:` is a program and its process, never a key.
- `\"password\":\"x\"` inside a JSON string compares `password` and keeps its escaped quotes.
- A key in `"` or `'` quotes, in typographic quotes, or in `\"` inside a JSON string, runs to its opening quote as a JSON member name does, so `"password!":"x"`, `'pass!word'='x'` and `"API Key"="x"` mask. Past 256 bytes or a line break, only the key characters before the closing quote are compared. A `:` or `=` ending such a key, blanks after it or not, is part of it, so `{"password:":"x"}` and `{"password: ": "x"}` take the separator after the quote. One inside such a key, as in `"pass=word"=x`, masks `word` and `x`.
- A bare key ending in up to four ASCII marks reads with them, so `password!=x` and `password != x` mask. Brackets, quotes and `/` are no marks and a `\` ends none, so the paths `/api/token/: 401` and `C:\secret\: denied` keep their text, and a sentence such as `Did you pass?: maybe` reads as prose.
- A capitalised name of up to four words before a colon, `API Key:` or `Session ID:`, is one name.
- An invalid UTF-8 sequence joins a name's words as `-` does.

Headers and schemes:

- After `Cookie:` or `Set-Cookie:`, a value opening with a `name=value` pair runs to the end of its line, or to the quote closing a string around it. A quoted cookie value, `token="x"`, `token=\"x\"` or `token= "x"`, is read to its close.
- After `X-Auth`, `Proxy-Authentication`, `Proxy Authentication`, `auth.header` or a name holding `authorization` or `authorisation`, with `:` or `=`, the value is a scheme and its credentials. A bare `auth:` masks one word, as it so often names a method or an outcome. A scheme after it, as in `auth: basic ...`, takes its credentials too.
- After any other `key:`, a scheme and a credential, as in `X-Upstream: Basic dXNlcjpwYXNz` or with the credential in quotes, mask the credential and keep the scheme. A credential is 8 or more token characters mixing two of lower case, upper case and digits after its first, so `Plan: Basic tier` and `Plan: Basic Enterprise` stay. A structured field holding only a scheme and a credential is masked whole, under any name or none.
- After a key holding an `auth` word and no other credential word, an outcome word (`SUCCEEDED`, `FAILED`, `denied`, `ok` and the like) stays. So `Authentication: FAILED` is left and `auth_password=FAILED` is masked.

## Flags in free text

- `--password x` and `-api-key x` mask the next shell word, unless it is another flag. So does `–Password x` with PowerShell's en dash, em dash or horizontal bar (U+2013, U+2014, U+2015). Quoted and bare pieces with no blank between them are one word, so `--password "a""b"` and `--password a"b"` mask whole.
- Outside any string a `\"` followed by a letter or digit is a shell's escaped quote, so `--password a\"b` masks whole. A `\"` followed by punctuation still ends the value, as an escaped-JSON string's close does.
- After `--authorization` or a scheme the credentials are masked too. Any other flag's argument is read as text, so `--cmd "--password x"` masks. `--password=` ending a line or JSON string stays.

## Pairs and quotes in free text

- On a cmdlet that also takes `-PassThru`, a bare `-Pass Foo` masks `Foo` as a password. It over-masks and never leaks, by design.
- A `name=` or `"name":` naming a credential masks the `value` right after it. PowerShell module logging writes `ParameterBinding(Connect-Thing): name="AdminPassword"; value="x"` and a config file writes `<add key="DbPassword" value="x"/>`. The keys are `name`, `key`, `field` or `header`, then `value` or `val`, with white space and at most one `;`, `,` or `&` between them.
- A value in a `"` or `'` string, a flag's or a pair's, ends at that string's close, with or without a space before the next `,` or `}`. In a `\"` string a `\\\"` leaves a flag's or a wrapper's end unclear, so it masks to that string's close.
- A letter, digit, `$`, `_` or `@` straight after the quote that ends a value, as in `'--password 'x''`, `password="a"x` and `Authorization: b"x"`, leaves its end unclear. The value masks to the end of its line or of the string around it, unless the next pair starts there, as in `password="x"user="bob"`. A cookie's value has no such exception, as it holds pairs of its own.
- Where the end is unclear and the line ends in another credential's name, as in `password="a"x token=[`, the mask goes on to the first blank line. A value with a clear end takes no line after it.
- A key may stand in any run of quotes, backslashes and backticks that opens and closes it alike, as `""password""` in a CSV cell does.
- `curl -u ""bob:x""` and a plain text `&quot;password&quot;: &quot;x&quot;` aren't read, so `x` stays.
- A wrapper such as `Some(...)` inside a `"` or `\"` string never reads past that string's close. A quote left open there stops at the close when a pair or the line's end follows, and masks on over a bare word, so `say "hi password='x" y` masks `y`.
- A doubled quote with no close masks to the end of its line. It stops at the first doubled quote when a `=`, `:`, `,`, `;`, `}` or `]` comes before the line ends. Between double quotes a backtick escapes a double quote, and nowhere else.

## Separators, escapes and terms

- A key and its value may be set apart by a full-width colon or equals sign (U+FF1A, U+FF1D), by `%3A`, `%3D`, `%253A` or `%253D`, or by `=>`, `:=` or `::=`. `==` compares and is no separator.
- A quoted word after another `=>` is that `=>`'s value, so `handler => 'token' => 'abc'` stays. A bare one is a key, so `x => passwd => p4ss` masks.
- A value after `%3D` runs to the next space or `&`, so `%26` doesn't end it and what follows is masked with it.

Escapes and characters:

- In JSON, free text reads an ASCII letter or digit written `\u00XX` as itself, so `p\u0061ssword` is `password`. JSON in a JSON string reads the same, and no deeper. `pa\x73sword` and `%70assword` are no credential names. `%5B` and `%5D` read as brackets.
- A colour or erase code, such as `ESC[31m` or `ESC[K`, raw or as `\u001b`, draws nothing, so the name, value or key it splits reads whole, and a letter straight before one joins a card word after it, as `infoESC[31mcard` does. One inside a value goes with the mask and one beside it stays: `password=ESC[31mhunter2ESC[0m` becomes `password=ESC[31m[MASK]ESC[0m`. Other codes read as blanks.
- A JSON line's `\n`, `\r` and `\t` read as blanks too.
- A keyword is searched for in the 30 characters before a value. A token another layer wrote counts as one, whatever its rule id, so `creditcard: seen, 4111111111111111` keeps its anchor once `seen` is masked.
- A field's key counts as a word before its value, split at `_`, `-` and case. `{"pan": "4111111111111111"}` and `{"ccNum": ...}` are anchored.
- An address's domain parts at any dot [IDNA](uri.md) reads as one (U+3002, U+FF0E, U+FF61), and its last part holds a letter.
- A value wrapped as `Name(...)` is masked whole when the name is letters and digits of any script. So is a bare `(...)` that closes, as in `password: (abcdef, hunter2xyz)`.
- After a colon, a YAML `!tag` or `&anchor` masks with the value after it on its line, or as far as a quote after it left open runs. A `|` or `>` block header masks the lines indented under it.
- A secret takes the combining marks after it, so none is left to sit on the token.
- A credential term with no letter or digit is a build error, as an unknown rule id is. A term is compared as a name is, its case folded, so one in any script matches. The exception is a Greek term that ends in `ς`: give it with `σ` as well, or its capitals don't match.

## Cards and account numbers

- A gap between a card's digits holds up to three spaces, tabs, dashes, dots or underscores, so `4111 - 1111 - 1111 - 1111` and `4111_1111_1111_1111` are cards beside a card word. With no card word, only a 4-4-4-4, 4-6-5 or 4-6-4 grouping of spaces or dashes, the same gap throughout, makes a card. Dots alone never do, since versions and addresses use them.
- A card isn't found with zero-width characters, combining marks or keycaps between its digits, or in superscript digits.
- A card has no ASCII letter, digit or `_` beside it, so one set straight after text in a script written without spaces is found, and an IBAN is too. A Chinese, Japanese, Korean or Russian word for a card counts as `card` does. A card word inside a longer word doesn't, though a case change splits one, as in `myCCs`. `card1` and `pan2` do.
- An IBAN reads in either case, its groups set apart by up to three of the characters a card's are. An id the check rejects is tried again at each shorter end, so `IBAN GB82WEST12345698765432 100 EUR` and `+14155552671 2024-01-01T10:00` are found.

## Where it differs from gitleaks

The bundled gitleaks rules agree with gitleaks on every test string of the release they track, and a test runs every one with `AllowMarker::Honour`. The differences are deliberate:

- gitleaks reads `regexTarget = "line"` against the first finding's line in a fragment. grippo reads each finding's line.
- Go's `\s` leaves out vertical tab. regex-syntax's ASCII `\s` includes it.
- A rule reads a space of another script, U+00A0, U+3000 and the rest, as `\s`, so a secret that must end at white space is found before one. gitleaks' `\s` is ASCII only.
- Rules gated on a file path are left out, as text has no path.
- A `gitleaks:allow` on a line is ignored by default, because whoever writes a line controls it. `AllowMarker::Honour` restores gitleaks' behaviour.
- A rule reads on from the end of each secret it finds, so the text a match reads after its secret can start the next match.
- A find an allowlist or the entropy gate leaves hides nothing. gitleaks reads on past its end, and grippo from a character past its start, so `api_hash=...` inside an allowlisted `token_note=api_hash=...` is found. A match giving the same secret again is passed over. Those reads cover at most four times the text and 1 KiB, and a find past that is masked, so the work stays linear.
- A config key grippo doesn't know fails the read, so a misspelt `condition` can't widen an allowlist. gitleaks' own `title`, `minVersion`, `description` and `tags` read and do nothing, and `[extend]` isn't supported. An older config's one `[rules.allowlist]` reads as the rule's first allowlist.

The gitleaks rules are the release named in the header of `gitleaks.toml`, and grippo's own sit in `grippo.toml`.

## Tokens and the report

`Redaction` picks what a find becomes. `Mask` is the default:

| `Redaction` | Writes |
| --- | --- |
| `Mask` | `[<RULE>_REDACTED]`, as in `[AWS_ACCESS_TOKEN_REDACTED]` |
| `Hash(key)` | `[<RULE>_<32 hex>]`, a keyed hash of the secret |
| `Observe` | Nothing, only the count |

`<RULE>` is the rule id upper-cased with `-` as `_`. A `Hash` token is the first 16 bytes of HMAC-SHA384 over the secret, so one value hashes the same on every host that shares the key. A value written exactly as a token is left as it is, so a second scrub changes nothing.

Overlapping secrets become one token, for the one that starts first. Under `Hash`, a credential the text layer finds gets the token the field layer writes for the same value, read without its quotes and with a double-quoted value's JSON escapes undone. So `password='x'` in a line and `{"password":"x"}` in a record match. A scheme and a credential hash by the credential alone in both layers, so `Authorization: Basic dXNl...` in a line and `{"auth":"Basic dXNl..."}` in a record match. `rule_token(id)` gives a rule's `<RULE>` stem. `HASH_ALGORITHM` names the hash.

`HashKey::new` takes a key of `MIN_HASH_KEY`, 16 bytes, or more. A shorter key can be found by trying keys against one token, and with it a hashed card number or short id found by trying every value. `HashKey::new_short` takes one, to match tokens an older short key wrote. Neither takes an empty key.

`Report` counts by rule and kind: `redacted`, `observed`, `allowlisted_value`, `low_entropy`, `excepted_field`, `malformed` and `log_fp`. Each row has its layer, `secret`, `field`, `text` or `pii`, and never a matched value or where it was. Log the `Report`, never a `Finding`'s bytes.

A build is `Strictness::Strict` by default. A rule or field path it can't run fails the build, so a scrubber that builds runs every check it was given. `Strictness::Lenient` leaves those out and `Scrubber::skipped()` lists them and why. A rule gated on a file path, which text never has, is listed there either way and fails no build.

See [Windows command lines](windows.md) for how to split a command line before it's scrubbed.
