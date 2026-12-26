# What each area's tests check

The suites behind each part of grippo. To add real data and a test over it, start with [testing](testing.md).

## Logs we produce

`own-syslog`, `own-httpd`, `own-nginx` and `own-zookeeper` are the output of servers run in containers. `windows-lab` is PowerShell 5.1 and event log output from two Windows images. `lab-hec` is what the OpenTelemetry Collector's Splunk HEC exporter posted, and `lab-beats` is what Filebeat wrote, both run in containers pinned by digest over synthetic logs. We made them, so they're Apache-2.0 and need no upstream (`fetch = "own"` in the manifest). Every CI run reads them, while only the `corpus` workflow sees fail2ban's and loghub's samples, so they cover the same formats where a stock image exists.

`scripts/own_logs.py` builds images pinned by digest: Debian running sshd, postfix, dovecot, named, vsftpd, cron and rsyslog, then httpd, nginx and ZooKeeper. `scripts/own_logs/traffic.py` drives them the same way every run, from RFC 5737 and RFC 3849 addresses, and the logs are kept unchanged. rsyslog writes each program's lines as RFC 3164 with a PRI, as RFC 5424, and in the file format with no PRI. Nothing goes into the corpus if a log holds an address or name outside those ranges, loopback, link-local, the `example` domains and a few names the software prints.

```sh
python3 scripts/own_logs.py --work ~/own-logs --rows rows.toml   # an empty directory
python3 scripts/own_logs.py --reuse --work ~/own-logs --rows rows.toml   # check and write the kept logs again
```

A run gives new timestamps, process ids and session ids, so the committed files are one run and the manifest holds their sha256. `scripts/windows_lab_gen.ps1` runs as Administrator on a Windows image. `scripts/windows_lab.py` then swaps the machine name, domain SID and public addresses in the decoded text and writes it back with the same BOM and line ends, so the encodings are as Windows wrote them. `python3 scripts/corpus_fetch.py --check` re-hashes these files.

## Scrub labels

`tests/fixtures/scrub/labels.toml` names records of the corpus, each secret a scrub must take out and each value it must leave. `crates/grippo/tests/scrub_labels.rs` checks them. A label is what a person reads in the record against what [scrub](scrub.md) promises, never what grippo prints.

Each row has these keys:

- `promise` - The promise the row tests: 1 a record, 2 JSON held in a string, 3 free text, 4 with or without a name, 5 personal data
- `call`, `chain` - `scrub_text`, `scrub_json`, `scrub_xml` or `fields`, and the parse chain `fields` reads the record by
- `source`, `file`, `line` - The record, by its manifest id and path. Line 0 is the whole file
- `sha256` - The first 16 hex digits of the record's hash, so a line that moves fails
- `on` - Opt-in rules and regions to turn on
- `made_up`, `swap` - Made-up text put in place of the record's own. `{+}` splits a key in a provider's format, so no push scanner reads it as one
- `secrets`, `keep` - The exact text that must go, and the text that must stay. A row with `secrets` has both

The test holds each row to these rules:

- A row with no `secrets` must come back unchanged.
- Any 3 characters in a row that only the secret holds count as a leak, so a mask that stops short fails. A secret with no such run leaks when it survives whole.
- A second scrub must give the same bytes, and a `scrub_json` record must stay JSON, each value left unmasked of its kind.
- Never change a label to fit the output.

## Hostile input

`crates/grippo/tests/hostile_input.rs` runs every format the build has, and an instance of each one that builds only from settings, over hostile rows on a worker's stack with its bytes counted. On a `grok:` or `auto` chain, a corpus record over its bound that allocated 2 MiB or less is parsed again, and passes when the warm parse is in bound. grok's lazy DFA cache grows on a thread as records reach new states.

Its growth checks count user-space instructions. A host that gives no count (a VM with no PMU, or `perf_event_paranoid` above 2) skips each one with a `SKIPPED` line and a running total. With `GRIPPO_REQUIRE_PMU` set a skip is a failure, so the bench host can't pass a growth check it never ran. The local gate sets it, because the build hosts have a PMU. Hosted CI runners have none, so CI skips every growth check and the local gate is where they run.

## Windows command line tests

`crates/grippo/src/sub/text/windows/tests.rs` holds Microsoft's table, every command line in the attack_data Sysmon and Security logs, the quote-insertion cases and a property test that quotes a generated argv as Windows expects and splits it back. A second reading of the rules, written as one pass over characters, must agree with the scanner on any generated line. Real Windows 4688 events carrying these quoting cases are read from the corpus's `windows-lab/<image>/security_4688.xml`.

The `PairCloses` rule is held to a port of Go's `readNextArg` on Go's `TestCmdArgs` lines, real command lines and generated ones. `crates/grippo/src/sub/text/windows/powershell/tests.rs` holds each row of the PowerShell table and the PowerShell command lines of the attack_data logs. Those logs hold no curly quote or en dash, so the typographic cases come from hand-written rows.

## Dialect tests

Each regex dialect is held to the engine it reads: `java.util.regex` for Java, `pcre2test` for PCRE2, node for JavaScript and CPython for Python. The replacement syntaxes are held to node, CPython and GNU sed. `scripts/dialect_oracle.py <dialect> <mode>` runs the engine and writes its answers under `tests/fixtures/dialect/`.

- `corpus` rewrites the committed fixture from patterns taken from public code under permissive licences, each named by its source line and commit, and from ours, over a set of haystacks. With `--check` it fails instead when the engine now answers differently.
- `random` writes answers for seeded random patterns (`--count`, `--seed`, `--out`).
- `python-multiline` runs CPython over the multi-line `$` patterns of the corpus and our own, on syslog lines joined by LF and by CRLF.
- The `java-possessive`, `pcre2-possessive`, `python-possessive`, `pcre2-possess`, `pcre2-casefold` and `js-casefold` dialects hold possessive repeats and case folds.

The `random` mode writes to a file that the test finds through one variable for each dialect:

| Dialect | Engine | Random fixture variable |
| --- | --- | --- |
| `java` | `java.util.regex`, in an image pinned by digest | `GRIPPO_DIALECT_JAVA_FIXTURE` |
| `pcre2` | `pcre2test` | `GRIPPO_DIALECT_PCRE2_FIXTURE` |
| `js` | node | `GRIPPO_DIALECT_JS_FIXTURE` |
| `python` | CPython | `GRIPPO_DIALECT_PYTHON_FIXTURE` |
| `replace-js` | node | `GRIPPO_DIALECT_REPLACE_JS_FIXTURE` |
| `replace-python` | CPython | `GRIPPO_DIALECT_REPLACE_PYTHON_FIXTURE` |
| `replace-sed` | GNU sed | `GRIPPO_DIALECT_REPLACE_SED_FIXTURE` |

Every engine except Java runs from the PATH and writes its own version into the fixture.

The tests hold the dialect to every match on every haystack of each corpus row it reads. JavaScript without `u` skips haystacks past U+FFFF. A pattern it can't read is rejected by name, and the test lists the rejections and prints how many it read and rejected. Without the backtracking tier fewer patterns read, because the ones that need it are rejected as well. Java rows of ours also check flag groups inside groups on the backtracking tier, and `\R` giving back its `\n`.

A random fixture fails the test when it holds fewer than 500 patterns, or when the dialect reads too small a share of what the engine reads. The floor is 30% for PCRE2, JavaScript and Python. Java's is 20%, or 5% where the build has neither the backtracking tier nor `format-kv-patterns`.

The replacement fixtures hold templates from the public code each row names, and rows of ours for each syntax. sed reads a pattern as an extended expression, so the rows keep only patterns that sed and the regex crate both read.

## The dialect workflow

The `dialect-oracle` workflow runs each engine on every push to main and beta, on a pull request that touches a dialect reader, the script or the fixtures, every night and on demand. It checks the committed fixtures with `--check`, draws 2,000 random patterns (1,000 templates for each replacement syntax) and fails when an engine no longer gives the committed answers or the dialect reads a random pattern differently.

- It builds pcre2test from the release tarball, checked against its digest, and pins node and CPython by version in the workflow.
- A push or pull request draws the same random patterns each time, so a change fails only on a case it caused. The nightly and manual runs seed from the run number and draw new ones.
- The Python character tables are written from CPython by `scripts/python_tables.py`, and the workflow checks them.

## Filter tests

The CEL filter tests in `crates/grippo/src/sub/expr/expr/cel_interpreter_tests.rs` run generated filters and value expressions over generated records through the cel crate's interpreter on the same context, filters compact and pretty-printed. A set must agree with its filters run alone. The two must give the same result every time, and the one-pass and lazy reads of the same bytes must agree.

The named cases are the DNS filters of a consuming project, the type, presence and number edges, the `size()` and `int()` edges, a NaN against each ordering, and how deep a `+` chain may go. The `size()` and `int()` edges cover multi-byte strings, empty values, missing fields, a string that isn't an int and a double past `i64`. Every line of the naughty-strings list runs through `size()` on both sides.

With the `expr-cel` feature on, every filter and value those tests generate also runs through the fallback and has to give the [lowered](expr.md#the-subset) answer, error kind included. More tests add:

- `has()` of a bare name and root keys holding a dot, under all eight mixes of `root_presence`, `missing_parent_false` and `dotted_root_keys`.
- The same mixes over each corpus JSON file's own fields on up to 20 of its records, JSONTestSuite's malformed documents included, and the raw JSON fault tables on both engines.
- A rules engine's classifier rules under its options, and each of its `has()` rules joined by `&&` and `||` to each rule only cel runs.
- Forms the lowering rejects (two fields compared, macros, arithmetic, conversions, ternaries, list and map literals, indexes) mixed with lowered leaves. The fallback has to give cel's answer on a context holding every root field, over compact JSON, pretty JSON, lookups one path at a time and a parser's fields.
- The routed tree held to ANTLR's on every CEL conformance line, and on the starts of the selections and calls `names()` reads.

## False-positive recount

[False positives](false-positives.md) publishes an upper bound for each counted check, found by a float search. Each bound sits past the root the search finds by 1e-9 of the nearer of p and 1 - p, and one float more. That outruns the search's float error and moves no printed figure.

Each lane's test counts the committed corpus again, rebuilds every published row from that count, and fails when a row, a count or the digest of what a check does has moved.

- The digest covers what the check takes of the corpus and what it matches of a fixed probe set: random strings, corpus values cut short, and values set in context. A field's probes are scanned from their start and after a space, `=`, a quote, a letter and a digit.
- A write stopped between a table and its counts fails the test. The counts file names a hash of both files, and the recount checks the counts.
- A corpus id is the tiers counted and the sha256 of every file of those tiers: its path, unit, format, tags, header lines and bytes.

## Time zones and CEL conformance

The time tests compare every zone's offsets with the bundled chrono-tz database, at CEL's first instant, in 1800 and every few days from 1850 to the end of 2099, and list each zone that differs with its years in `crates/grippo/src/sub/expr/expr/time/tests.rs`. Most are rule changes made after that database, such as Vancouver and Casablanca. The rest are corrected history before 1976, and `EST5EDT` and its three kin before 1967, which the database makes links to a city.

Every timestamp and duration case of cel-spec's conformance suite passes.

## Reader and parser tests

Each of these runs over generated input beside the corpus, and compares with a reference where the bullet names one.

- JSON `Paths`: generated records written compact, spaced and with escaped keys and strings. Every slot is compared with serde_json reading the text into a tree: the value's text, its type and the kind of miss. A record cut at a random byte keeps each answer or says malformed, and a string cut at every byte is whole or malformed.
- JSON `KeyIndex`: generated objects with repeated keys. The index must give each member's decoded name and exact span. A splice of random strips and sets is held to a model. serde_json reads the result as the same object, every other member's bytes are kept, and a tail read equals the forward read's last member for every name.
- key=value: fixed cases and the corpus, plus generated lines across the delimiter pairs, both whitespace modes and `standalone` on and off. Each is held to a reference reader.
- Query strings: compared with the form_urlencoded crate on a fixed table and on generated input.
- Prometheus: generated scrapes are read back and each sample is compared with what was written.
- CSV: lenient quoting and the byte order mark are checked against csv-core over generated input split at each byte and a byte at a time, and over the corpus's CSV files.

## User agent and read tests

`crates/grippo/src/sub/ua/ua/tests.rs` reads uap-core's test files from the directory `GRIPPO_UAP_CORE` names. That test is ignored by default and prints a message when the variable is unset. Each string gets the file's expected answer, and ua-parser's answer on the string and on its upper- and lower-cased forms. Generated strings are checked against ua-parser's answer on hand-written rules. Hand-written tables cover a bad pattern, a family template with no group (rejected with `MissingGroup`) and an empty table. `crates/grippo/benches/ua.rs` times each domain against ua-parser from the same directory.

The reads differential test mutates the corpus's JSON records up to 4 KiB (cut, flipped bytes, bad escapes, control characters, stray punctuation, bytes that aren't UTF-8 and deep nesting) and holds every way of reading a path to what `find` gives for it alone. A second check holds `find` to fail on records serde_json rejects. The differential test runs on x86_64 and aarch64, and `PROPTEST_CASES` sets its case count.

## Gaps

Where the corpus is thin, and what we tried:

- GELF. No GELF messages under a licence we can ship. go-gelf holds its samples inside Go code, and a log shipper's GELF test builds its own. The gelf parser runs over the corpus JSON records instead.
- W3C with quoted values. IIS never quotes, so a quote in its logs is the client's, and a proxy's quoted `cs(User-Agent)` is read from hand-written rows only.
- CRI. A handful of lines, lifted from the container parser tests of the OpenTelemetry Collector and a log shipper. The search found no published raw CRI log file.
- Docker lines with a credential in their JSON. The published ones hold none, so the scrub labels put a made-up one in. The AWS CLI's examples hold the one real layout, a secret's JSON in `SecretString`.
- psql and a password. The published commands take it from `PGPASSWORD` or a prompt, so none has one on its line.
- PEP 440's version list, node-semver's tests and PostgreSQL's own docs. Their licences aren't ones a committed source may have.
- Protobuf. No binary file: the tests encode [OTLP](formats-data-reference.md#otlp-protobuf) logs from the protocol's examples and the Collector's YAML. The protobuf conformance suite is binary and lives in a large repo, so it isn't in the corpus.
- compose. It has no input format of its own. Its parts are the field scanners, which the corpus does cover.
- Java and strftime date patterns. Those corpora are patterns, not data, and still come in through `GRIPPO_JAVA_DATE_FORMATS` and `GRIPPO_STRFTIME_DATE_FORMATS`.
