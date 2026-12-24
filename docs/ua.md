# User agents

`ua` names the browser, the operating system and the device in a user agent string. The first rule whose regex matches wins, and the rule's replacement fields fill in the answer. The rules are uap-core's, the ua-parser project's rule set, and the answers are ua-parser 0.2.2's, field for field. <!-- doclint-disable-line DOC-AGE-2 -->

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::ua` | `ua` | `crates/grippo/src/sub/ua/ua/mod.rs` | `UaParser::new(&rules)` |

grippo ships no rules. You pass the table in, laid out as `regexes.yaml` is (`user_agent_parsers`, `os_parsers` and `device_parsers`, each rule with its `regex` and replacement fields), and read it with whatever YAML or JSON reader your app has. `Rules` derives serde's `Deserialize`, ignores keys it doesn't know and takes a missing list as empty. You pick the uap-core release. To read as Elasticsearch 9.2.2's `user_agent` processor does, bundle uap-core v0.10.0's `regexes.yaml`: the `regexes.yml` Elasticsearch ships, <https://github.com/elastic/elasticsearch/blob/v9.2.2/modules/ingest-user-agent/src/main/resources/regexes.yml>, matches that release's file apart from the licence header and two whitespace-only lines. Elasticsearch's device type comes from its own `device_type_regexes.yml`, which grippo doesn't read. <!-- doclint-disable-line DOC-AGE-1 -->

<!-- doctest: ignored, it reads `regexes.yaml`, which uap-core ships and the crate doesn't -->
```rust,ignore
use grippo::ua::{Rules, UaParser};

let rules: Rules = serde_saphyr::from_str(&std::fs::read_to_string("regexes.yaml")?)?;
let parser = UaParser::new(&rules)?;
let mut scratch = parser.scratch();
let client = parser.parse_with("Mozilla/5.0 (Linux; Android 14; SM-A515F) ...", &mut scratch);
let family = client.user_agent.map_or("Other".into(), |ua| ua.family);
```

`UaParser` is built once and is `Send + Sync`. It has four lookups: `user_agent`, `os`, `device` and `parse` for all three. `None` means no rule matched, which uap-core reports as the family `Other`.

Each lookup takes a buffer from the parser's pool. The `_with` forms (`parse_with`) take your own `UaScratch`, which a hot loop keeps per thread. A `UaScratch` holds the per-rule capture slots and the candidate list, so a lookup on a warm scratch allocates only when a family or `$N` template builds new text, a rule is tried for the first time or the candidate list outgrows its capacity. A scratch from another parser is rebuilt on first use, and a pooled lookup builds one when the pool is empty.

The table shows how each answer field fills, with and without a replacement in the rule. It follows ua-parser's resolvers. A `-` is `None`.

| Field | Replacement given | No replacement |
| --- | --- | --- |
| Browser family | non-empty text, every `$1` replaced by group 1 | group 1, else empty |
| Browser versions | the text as written if not empty, never a template | groups 2 to 5 |
| OS family and versions | text as written, or a `$N` template expanded and trimmed | groups 1 to 5 |
| Device family, model | text as written, or a `$N` template expanded and trimmed | group 1 |
| Device brand | text as written, or a `$N` template expanded and trimmed | - |

A template that expands to nothing gives none, and a replacement that is only spaces counts as absent for the OS and device fields. A group that took no part or matched nothing gives none. A family with no answer is empty text. `UaParser::new` fails with `UaError::MissingGroup` for a browser family template that names `$1` with no group to take it from. Fields borrow from the input string and the parser. Only a template's text is owned.

## How a string is read

grippo rewrites each regex before it builds, as ua-parser does. `\d`, `\D`, `\w` and `\W` become their ASCII sets, and a `{0,N}` or `{1,N}` outside a class with N of three digits or more reads as `*` or `+`. The second changes an answer only on a run longer than N and keeps the build small. Everything else reads in the regex crate's syntax, Unicode classes included. A pattern that can match part of a character, such as `(?-u:.)`, is rejected, and an empty match never falls inside one.

A device rule with `regex_flag: 'i'` folds Unicode simple case, as ua-parser's regex does, so a string that spells `k` as KELVIN SIGN matches in both.

An empty regex is rejected whatever the rule's `regex_flag`, where ua-parser would match every string with it.

A lookup runs the regexes of candidate rules only. grippo walks each rule's regex for the literals any match must contain and makes a rule a candidate when its literals appear in the string. Rules with no literal worth searching for are always candidates, and a non-ASCII string adds every rule that folds case. Candidates run in rule order until one matches, so a string that matches nothing runs them all. The regex still runs on each candidate, so the answer is always the regex's.

`UaParser::tier_counts(domain)` says how many of one domain's rules (`Domain::UserAgent`, `Domain::Os` or `Domain::Device`) run on each `strmatch` [tier](strmatch.md#tiers). See [how a lookup compares with ua-parser](performance.md) for the cost.

Every string in uap-core's test files gets ua-parser's answer, as written, upper-cased and lower-cased.

See [`strmatch`](strmatch.md) for the signature sets that pick a lookup's candidates.
