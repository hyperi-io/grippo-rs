# Testing

A test here counts when its area runs on real data someone else wrote. Hand-written strings don't cut it on their own.

Hand-written strings test what the author imagined. Real logs carry what nobody imagined: a Windows-1252 byte inside a firewall message, a CEF value with `\=` in it, a 20 KB structured-data block, a scanner's `\x16\x03` where the request line should be.

So every area runs a `for_each_record` loop over at least one real source: each parser, framing, grok and its stock formats, the [field scanners](field.md), `strmatch`, scrub, CEL, JSON, XML, time, convert, uri, ua, domain and the decoders. Hand-written cases are still welcome. They're fast, they pin one specific case, and they say exactly what broke. They're never the primary or only data for an area.

A change to an area that has no real source isn't done. Find one, or say in the PR which sources you tried and why none fit.

## The corpus

The corpus sits in `crates/grippo-bench/benches/instr/fixtures/`, inside the bench crate, so that crate's git tree id changes with any fixture and with nothing else. Its `manifest.toml` lists every source: where it came from, the commit it's pinned to, the sha256 of each file, the licence we read and the format tags it feeds. It's the one place to look.

There are two tiers.

- Committed. Sources live under `<id>/` beside the manifest, and CI reads them with no network. A big sample is kept gzipped and `for_each_record` unpacks it through flate2, so a test never knows. Small text stays plain so a diff reads. A test caps each source at 512 KiB and the lot at 5 MiB, a gzipped file counted at its packed size. No Git LFS.
- Local. Sources we can't ship ('you can read it, you can't hand it on'), such as fail2ban's test logs (GPL-2.0) and loghub's 2k samples (research use only). `scripts/corpus_fetch.py` pulls them into a cache outside git. A test reads a local file when the cache has it and prints one skip line when it doesn't.

`cargo nextest run --all-features` runs the committed tier. For the local tier:

```sh
python3 scripts/corpus_fetch.py                # every local source
python3 scripts/corpus_fetch.py --tag access   # just the ones feeding a tag
python3 scripts/corpus_fetch.py --only loghub-2k
cargo nextest run --all-features
```

The cache is `$GRIPPO_CORPUS`, else `~/.cache/grippo-corpus`. loghub asks anyone who uses its logs to cite it: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu and Michael R. Lyu, 'Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics', ISSRE 2023. Its notice stays with the cache, never in git. `python3 fuzz/seed_from_corpus.py` seeds the `parsers`, `factory` and `framers` fuzz targets from the committed tier.

The `corpus` workflow fetches the local tier and runs every test over both tiers. It runs on each push to main and beta, and on a pull request that touches the corpus, the fetch script or the workflow. The `corpus-upstream` workflow re-checks every source against its upstream each week and opens an issue when one has moved. Pull requests aren't blocked by it, because they check the cached copies by sha256.

## Logs we produce

`own-syslog`, `own-httpd`, `own-nginx` and `own-zookeeper` are the output of servers run in containers. `windows-lab` is PowerShell 5.1 and event log output from two Windows images. `lab-hec` is what the OpenTelemetry Collector's Splunk HEC exporter posted, and `lab-beats` is what Filebeat wrote, both run in containers pinned by digest over synthetic logs. We made them, so they're Apache-2.0 and need no upstream (`fetch = "own"` in the manifest). Every CI run reads them, while only the `corpus` workflow sees fail2ban's and loghub's samples, so they cover the same formats where a stock image exists.

`scripts/own_logs.py` builds images pinned by digest: Debian running sshd, postfix, dovecot, named, vsftpd, cron and rsyslog, then httpd, nginx and ZooKeeper. `scripts/own_logs/traffic.py` drives them the same way every run, from RFC 5737 and RFC 3849 addresses, and the logs are kept unchanged. rsyslog writes each program's lines as RFC 3164 with a PRI, as RFC 5424, and in the file format with no PRI. The run stops before it writes anything if a log holds an address or name outside those ranges and example.com, example.org and example.net.

```sh
python3 scripts/own_logs.py --work <empty dir> --rows rows.toml
python3 scripts/own_logs.py --reuse --work <that dir> --rows rows.toml   # check and write the kept logs again
```

A run gives new timestamps, process ids and session ids, so the committed files are one run and the manifest holds their sha256. `scripts/windows_lab_gen.ps1` runs as Administrator on a Windows image. `scripts/windows_lab.py` then swaps the machine name, domain SID and public addresses in the decoded text and writes it back with the same BOM and line ends, so the encodings are as Windows wrote them. `python3 scripts/corpus_fetch.py --check` re-hashes these files.

## Reading the licence

Read the file in the repo itself, not the badge on the GitHub page, which often says `NOASSERTION`. The rule is short:

- MIT and its curl variant, BSD, Apache-2.0, CC0, CC-BY, the Unicode licence (CLDR data) and SQLite's public-domain blessing can be committed. CC-BY needs a line saying what we changed, and the row's `changes` field is that line.
- A page that names no licence but says the data 'may be freely redistributed' can be committed too, as `LicenseRef-freely-redistributed` with the sentence quoted in `licence_read`. NASA's web log is the one case, its client hosts swapped for stand-ins first.
- GPL, research-only, a product's own licence terms and anything unclear stay local. They never go in git, trimmed or not.
- Nothing under a source-available licence that limits competing use, either tier.

Every committed source's licence text goes under `LICENSES/<project>-<licence>.txt`, as `gitleaks-MIT.txt` does, and the row's `licence_file` names it. That file and the row's name, URL and `changes` are the attribution. NOTICE gets a line only where the licence demands one: an Apache-2.0 project whose own NOTICE file has notices that cover what we take. That row says `needs_notice = true` and holds the notices in `notice`, and the licence test checks NOTICE carries them. NOTICE itself is the owner's to edit.

## Adding a source

Find it first. Other parser projects' test fixtures and published sample sets are the usual places. The manifest's rows show what's worked. Read its licence as [Reading the licence](#reading-the-licence) says, then add the row.

Gzip a sample over about 100 KB: `gzip = true` on the row. The fetch script writes only the local tier, so a committed file is copied into `<id>/` in the corpus as the row builds it, gzipped where the row says.

Add the row. Pin `ref` to a commit, never a branch. Tag each file with the format names the tests iterate by (`syslog`, `cef`, `access`, `json` and so on, the full set is in the manifest). Say what `keep` takes:

- `all`
- `all drop 10-20` to leave out lines 10 to 20
- `head 400` for the first 400 lines
- `extract NAME` for an extract rule in the fetch script, which turns something like a Go test file into one record a line
- `extract lines grep TEXT` to keep the lines holding TEXT

Leave `sha256` as 64 zeros, run `python3 scripts/corpus_fetch.py --only <id> --check`, and copy the real hash out of the error. `--check` rebuilds each committed source from its upstream copy, downloaded when the cache holds none with the row's hash, and fails when the committed copy isn't what the row builds.

## A test over the corpus

A test loops over the records of the tags it covers and tallies what each check found:

<!-- doctest: ignored, a fragment of the crate's test helpers, which an outside crate can't reach -->
```rust,ignore
use crate::shared_tests::corpus::{Join, Tally, for_each_record_of};

let mut tally = Tally::default();
for_each_record_of(&["cef", "mixed"], |r| {
    let Some(seen) = tally.caught("cef", r, || read(&Cef::new(), r.bytes)) else {
        return;
    };
    tally.count("cef", r, seen.parsed);
});
tally.scales_longest("cef", Join::SPACE, |input| {
    read(&Cef::new(), input);
});
tally.finish("cef");
```

`for_each_record` hands you each line of a line file, or the whole of a file tagged as a document. `Tally::caught` catches a panic and holds no time, because an elapsed budget on one call fails whenever a shared host stalls the process.

Cost is held by `Tally::scales`:

- It joins copies of the longest record into an input of about 1 KB, at least four copies, and one 32 times longer, and runs each 5 times alternately. A record over 4 KiB isn't grown. A long run over a quarter second is timed twice.
- It fails when the fastest long run costs 256 times the fastest short one or more, the short one counted as at least a microsecond. Linear work costs 32 times, and work that rereads the input from each position 1,024.
- `Join` says how copies go together: on one line, on their own lines, as a JSON array, or in whatever wrapper the format needs. A format that stops reading at the first record costs the same at both lengths and passes.
- Where the code counts work units, as grok's steps do, `Tally::scales_work` takes the units instead of the time. It fails when the long input changes the outcome or spends 40 times the units or more. Time can't fail it, so a stalled host doesn't.
- Where the code has a work budget, a test asserts the budget wasn't spent instead.

`Tally::finish` fails on any problem, and on a file whose hit count fell more than 5% below its floor in the corpus's `hits.toml`. A new file with no floor fails too, and prints the row to add.

## What a test may assert

What a test may assert on real data is what holds for any input:

- no panic, and a cost that grows in proportion to the input
- a typed answer: a match, a no-match or an error, never an abort
- a field written back through the parser's own escape reads back the same
- agreement with a reference engine where we have one: the regex a grok pattern expands to, the regex crate for `strmatch`, cel for CEL, ua-parser for user agents, serde_json for JSON, jiff for ISO timestamps
- the same answer alone and mid-stream, and the same records at any read size
- the hit floor

What it may not assert is golden output. A real line's fields aren't ours to bless, and a golden file just freezes whatever the parser did the day it was written.

The parser, scrub and XML corpus tests also feed two mutations of every record, a stray 0xff in the middle and the record cut in half. That's a framing boundary and a bad code page, the two things real streams do most.

## When real data breaks a parser

It's a bug in the parser. Keep the line.

Fix the parser, and add the line as a hand-written case beside the fix so the reason is on record. If the fix has to wait, put the line in an `#[ignore]` test whose reason names the bug and the source line, and let the corpus loop skip that one record. Never trim the line out of the corpus and never loosen the check to make it pass.

## Hostile input

`crates/grippo/tests/hostile_input.rs` runs every format the build has, and an instance of each one that builds only from settings, over hostile rows on a worker's stack with its bytes counted. A corpus record over its bound on a chain that reaches grok is parsed again, and passes when that warm parse is in bound, because grok's lazy DFA cache grows on a thread as records reach new states, up to 2 MiB, or 64 KiB a regex past 32.

Its growth checks count user-space instructions. A host that gives no count (a VM with no PMU, or `perf_event_paranoid` above 2) skips each one with a `SKIPPED` line and a running total. With `GRIPPO_REQUIRE_PMU` set a skip is a failure, so the bench host can't pass a growth check it never ran. The local gate sets it, because the build hosts have a PMU. Hosted CI runners have none, so CI skips every growth check and the local gate is where they run.

## Windows command line tests

`crates/grippo/src/sub/text/windows/tests.rs` holds Microsoft's table, every command line in the attack_data Sysmon and Security logs, the quote-insertion cases and a property test that quotes a generated argv as Windows expects and splits it back. A second reading of the rules, written as one pass over characters, must agree with the scanner on any generated line. Real Windows 4688 events carrying these quoting cases are read from the corpus's `windows-lab/<image>/security_4688.xml`.

The `PairCloses` rule is held to a port of Go's `readNextArg` on Go's `TestCmdArgs` lines, real command lines and generated ones. `crates/grippo/src/sub/text/windows/powershell/tests.rs` holds each row of the PowerShell table and the PowerShell command lines of the attack_data logs. Those logs hold no curly quote or en dash, so the typographic cases come from hand-written rows.

## Dialect tests

Each regex dialect is held to the engine it reads: `java.util.regex` for Java, `pcre2test` for PCRE2, node for JavaScript and CPython for Python. The replacement syntaxes are held to node, CPython and GNU sed. `scripts/dialect_oracle.py <dialect> <mode>` runs the engine and writes its answers under `tests/fixtures/dialect/`.

- `corpus` rewrites the committed fixture from patterns taken from public code under permissive licences, each named by its source line and commit, over a set of haystacks. With `--check` it fails instead when the engine now answers differently.
- `random` writes answers for seeded random patterns (`--count`, `--seed`, `--out`). The test reads the file named by an environment variable.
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

The tests hold the dialect to every match on every haystack of each corpus row it reads. A pattern it can't read is refused by name, and the test lists the refusals and prints how many it read and refused. Without the backtracking tier fewer patterns read, because the ones that need it are refused as well. Java rows of ours also check flag groups inside groups on the backtracking tier, and `\R` giving back its `\n`.

A random fixture fails the test when it holds fewer than 500 patterns, or when the dialect reads too small a share of what the engine reads. The floor is 30% for PCRE2, JavaScript and Python, 20% for Java and 5% where the build has neither the backtracking tier nor `format-kv-patterns`.

The replacement fixtures hold templates from the public code each row names, and rows of ours for each syntax. sed reads a pattern as an extended expression, so the rows keep only patterns that sed and the regex crate both read.

## The dialect workflow

The `dialect-oracle` workflow runs each engine on every push to main and beta, on a pull request that touches a dialect reader, the script or the fixtures, every night and on demand. It checks the committed fixtures with `--check`, draws 2,000 random patterns (1,000 templates for each replacement syntax) and fails when an engine no longer gives the committed answers or the dialect reads a random pattern differently.

- It builds pcre2test from the release tarball, checked against its digest, and pins node and CPython by version in the workflow.
- A push or pull request draws the same random patterns each time, so a change fails only on a case it caused. The nightly and manual runs seed from the run number and draw new ones.
- The Python character tables are written from CPython by `scripts/python_tables.py`, and the workflow checks them.

## Filter tests

The CEL filter tests in `crates/grippo/src/sub/expr/expr/cel_interpreter_tests.rs` run generated filters, value expressions and sets over generated records through the cel crate's interpreter on the same context, compact and pretty-printed. The two must give the same result every time, and the one-pass and lazy reads of the same bytes must agree.

The named cases are the DNS filters of a consuming project, the type, presence and number edges, the `size()` and `int()` edges, a NaN against each ordering, and how deep a `+` chain may go. The `size()` and `int()` edges cover multi-byte strings, empty values, missing fields, a string that isn't an int and a double past `i64`. Every line of the naughty-strings list runs through `size()` on both sides.

With the `expr-cel` feature on, every filter and value those tests generate also runs through the fallback and has to give the [lowered](grok.md#what-lowers-to-native-steps) answer, error kind included. More tests add:

- `has()` of a bare name and root keys holding a dot, under all eight mixes of `root_presence`, `missing_parent_false` and `dotted_root_keys`.
- The same mixes over each corpus JSON file's own fields on up to 20 of its records, JSONTestSuite's malformed documents included, and the raw JSON fault tables on both engines.
- A rules engine's classifier rules under its options, and each of its `has()` rules joined by `&&` and `||` to each rule only cel runs.
- Forms the lowering refuses (two fields compared, macros, arithmetic, conversions, ternaries, list and map literals, indexes) mixed with lowered leaves. The fallback has to give cel's answer on a context holding every root field, over compact JSON, pretty JSON, lookups one path at a time and a parser's fields.
- The routed tree held to ANTLR's on every CEL conformance line, and on the starts of the selections and calls `names()` reads.

## False-positive recount

[False positives](false-positives.md) publishes an upper bound for each check, found by a float search. Each bound sits past the root the search finds by 1e-9 of the nearer of p and 1 - p, and one float more. That outruns the search's float error and moves no printed figure.

Each lane's test counts the committed corpus again, rebuilds every published row from that count, and fails when a row, a count or the digest of what a check does has moved.

- The digest covers what the check takes of the corpus and what it matches of a fixed probe set: random strings, corpus values cut short, and values set in context. A field's probes are scanned from their start and after a space, `=`, a quote, a letter and a digit.
- A sampled record with a match no one has judged stops the count.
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
- CSV: lenient quoting and the byte order mark are checked against csv-core over generated input split every way, and over the corpus's CSV files.

## User agent and read tests

`crates/grippo/src/sub/ua/ua/tests.rs` reads uap-core's test files from the directory `GRIPPO_UAP_CORE` names. That test is ignored by default and prints a message when the variable is unset. Each string gets the file's expected answer, and ua-parser's answer on the string and on its upper- and lower-cased forms. Generated strings are checked against ua-parser's answer on hand-written rules. Hand-written tables cover a bad pattern, a family template with no group (rejected with `MissingGroup`) and an empty table. `crates/grippo/benches/ua.rs` times each domain against ua-parser from the same directory.

The reads differential test mutates the corpus's JSON records (cut, flipped bytes, bad escapes, control characters, stray punctuation, bytes that aren't UTF-8 and deep nesting) and holds every way of reading a path to what `find` gives for it alone. A second check holds `find` to serde_json. The differential test runs on x86_64 and aarch64, and `PROPTEST_CASES` sets its case count.

## Gaps

Where the corpus is thin, and what we tried:

- GELF. No GELF messages under a licence we can ship. go-gelf holds its samples inside Go code, and a log shipper's GELF test builds its own. The gelf parser runs over the corpus JSON records instead, which checks it doesn't fall over and nothing more.
- W3C with quoted values. IIS writes `+` for a space, so the IIS logs in the corpus hold no quote, and a proxy's quoted `cs(User-Agent)` is read from hand-written rows only.
- CRI. A handful of lines, lifted from the container parser tests of the OpenTelemetry Collector and a log shipper. The search found no published raw CRI log file.
- Protobuf. One [OTLP](formats.md#otlp-protobuf) logs export. The protobuf conformance suite is binary and lives in a large repo, so it isn't in the corpus.
- compose. It has no input format of its own. Its parts are the field scanners, which the corpus does cover.
- Java and strftime date patterns. Those corpora are patterns, not data, and still come in through `GRIPPO_JAVA_DATE_FORMATS` and `GRIPPO_STRFTIME_DATE_FORMATS`.

See [CONTRIBUTING](../CONTRIBUTING.md) for the gates a change runs before it merges.
