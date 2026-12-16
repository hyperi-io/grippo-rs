# User agents

A user agent string read the uap-core way: the first rule whose regex matches names the browser, the operating system or the device, and the rule's replacement fields fill in the answer. The answers are ua-parser 0.2.2's, field for field.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::ua` | `ua` | `crates/grippo/src/sub/ua/ua/mod.rs` | `UaParser::new(&rules)` |

## The rule table and the answers

grippo ships no rules. You pass the table in, laid out as `regexes.yaml` is (`user_agent_parsers`, `os_parsers`, `device_parsers`, each rule with its `regex` and replacement fields), read with whatever YAML or JSON reader your app has. `Rules` derives serde's `Deserialize`, ignores keys it doesn't know and takes a missing list as empty. So you pick the uap-core release, and grippo carries none of its data.

<!-- doctest: ignored, it reads `regexes.yaml`, which uap-core ships and the crate doesn't -->
```rust,ignore
use grippo::ua::{Rules, UaParser};

let rules: Rules = serde_saphyr::from_str(&std::fs::read_to_string("regexes.yaml")?)?;
let parser = UaParser::new(&rules)?;
let mut scratch = parser.scratch();
let client = parser.parse_with("Mozilla/5.0 (Linux; Android 14; SM-A515F) ...", &mut scratch);
let family = client.user_agent.map_or("Other".into(), |ua| ua.family);
```

`UaParser` is built once and is `Send + Sync`. A `UaScratch` holds the per-rule capture slots and the candidate list, so a lookup on a ready scratch allocates only when a `$N` template builds new text. A scratch from another parser is rebuilt on first use, and a pooled lookup builds one when the pool is empty. Four lookups: `user_agent`, `os`, `device` and `parse` for all three. Each takes a buffer from the parser's pool, and the `_with` forms (`parse_with`) take your own `UaScratch`, which a hot loop keeps per thread. `None` means no rule matched, which uap-core reports as the family `Other`.

The fields fill as ua-parser 0.2.2's resolvers fill them:

| Field | Replacement given | No replacement |
| --- | --- | --- |
| browser family | text, every `$1` replaced by group 1 | group 1, else empty |
| browser versions | the text as written, never a template | groups 2 to 5 |
| OS family and versions | text, or a `$N` template expanded, trimmed, empty to none | groups 1 to 5 |
| device family, model | the same | group 1 |
| device brand | the same | none |

A replacement that is only spaces counts as absent for the OS and device fields. A group that took no part, or matched nothing, gives none. Fields borrow from the input string and the parser, and only a template's text is owned.

## How a string is read

Each regex is rewritten before it builds, as ua-parser does: `\d`, `\D`, `\w` and `\W` become their ASCII sets, and a `{0,N}` or `{1,N}` outside a class, with N of 100 or more, reads as `*` or `+`. The second changes an answer only on a run longer than N, and it keeps the build small: uap-core's text has 416 such repeats, and kept as written they cost 3.2x the memory (30 Nov 2026, the rules ua-parser 0.2.2 bundles). Everything else reads in the regex crate's syntax, Unicode classes included.

A device rule with `regex_flag: 'i'` folds Unicode simple case, as ua-parser's regex does, so a string that spells `k` as KELVIN SIGN matches in both.

An empty regex is rejected, where ua-parser would match every string with it.

Each rule's regex is walked for the literals any match must contain: exact strings while there are 16 or fewer, classes of 4 characters or fewer spelled out, and atoms of at least 3 bytes for browsers and operating systems and 2 for devices (ua-parser's lengths). The condition becomes one signature per AND clause, up to 64 a rule, in one `SignatureSet` per domain. The literals are read from the pattern as written, and a folded rule's signatures fold ASCII case in the set. A clause keeps only its rarest literals: one that more than 9 clauses of the table list is dropped from a clause that holds a rarer one, and a rule's repeated clauses are dropped. A rule past 64 clauses gets one signature of its literals that are always required and one set of which any will do.

A string's candidates are the rules whose signatures fire, plus the rules with no literal worth searching for, tried in rule order until one matches. The regex still runs on each candidate, so the answer is always the regex's.

## What a string costs

Over uap-core's test files (the rules and test files ua-parser 0.2.2 bundles):

| | Browser | OS | Device |
| --- | --- | --- | --- |
| Rules | 362 | 201 | 633 |
| On the `Regex` tier | 304 | 143 | 597 |
| Always tried | 2 | 0 | 1 |
| Signatures, before to after pruning | 841 to 841 | 327 to 327 | 2,698 to 1,885 |
| Test strings | 14,551 | 491 | 16,124 |
| Candidates a string, before to after | 4.68 to 5.16 | 2.96 to 2.96 | 11.70 to 13.46 |
| Regexes run a string, before to after | 2.36 to 2.61 | 0.94 to 0.94 | 4.55 to 6.15 |

The three rows with a pair of figures were counted on the committed lists of `tests/corpus/uap-core`, every list against each domain's rules, with the clauses as they were before pruning and after. Pruning leaves a few more candidates, and each costs one regex run, where a visit of a signature cost more.

Instructions a string against ua-parser 0.2.2, from `crates/grippo/examples/instr_ua.rs` on the build host (6 Dec 2026): browser 12,241 against 16,746, operating system 6,688 against 12,187, device 32,494 against 34,234, where the device row was 57,097 before pruning. Elapsed time a string: browser 3,478 ns against 5,479, operating system 2,387 against 3,794, device 14,915 against 16,305, with spreads of 4% to 20% over five repeats.

87% of the rules run on the meta regex engine, nearly all for an unbounded repeat. The always-tried browser rules are `(UC? ?Browser|U3)[ /]?(\d+)\.(\d+)\.(\d+)` and `([MS]?IE) (\d+)\.(\d+)`, whose `U3` and `IE` are under 3 bytes. `UaParser::tier_counts` gives the tier split for any table.

`crates/grippo/src/sub/ua/ua/tests.rs` reads uap-core from the directory `GRIPPO_UAP_CORE` names, in a test that is ignored by default and says so where the variable is unset. All 31,166 strings of its test files get the expected answer, and ua-parser 0.2.2's answer on the string as written, upper-cased and lower-cased. Hand-written rule tables cover every resolver path, a bad pattern, a family template with no group and an empty table, and generated strings are checked against ua-parser's answer.

`crates/grippo/benches/ua.rs` times each domain and all three against ua-parser 0.2.2 on the same strings, from the same directory.
