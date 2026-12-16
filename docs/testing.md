# Testing

A test here counts when its area runs on real data someone else wrote. Hand-written strings don't cut it on their own.

Why? A review of the suite found almost every test fed on strings its author typed. Hand-written strings test what the author imagined. Real logs carry what nobody imagined: a Windows-1252 byte inside a firewall message, a CEF value with `\=` in it, a 20 KB structured-data block, a scanner's `\x16\x03` where the request line should be. Our parsers had never seen any of it.

So every area runs a `for_each_record` loop over at least one real source: each parser, framing, grok and its stock formats, the field scanners, strmatch, scrub, CEL, JSON, XML, time, convert, uri, ua, domain and the decoders. Hand-written cases are still welcome. They're fast, they pin one specific case, and they say exactly what broke. They're never the primary or only data for an area.

A change to an area that has no real source isn't done. Find one, or say in the PR which sources you tried and why none fit.

## The corpus

`tests/corpus/manifest.toml` lists every source: where it came from, the commit it's pinned to, the sha256 of each file, the licence we read and the format tags it feeds. It's the one place to look.

There are two tiers.

- Committed. 34 sources under `tests/corpus/<id>/`, 4.6 MB in git and 20 MB once unpacked. CI reads them with no network. A big sample is kept gzipped and `for_each_record` unpacks it through flate2, so a test never knows. Small text stays plain so a diff reads. A test caps each source at 512 KB and the lot at 5 MB, a gzipped file counted at its packed size. No Git LFS.
- Local. Sources we can't ship ('you can read it, you can't hand it on'). Today that's fail2ban's test logs (GPL-2.0) and loghub's 2k samples (research use only). `scripts/corpus_fetch.py` pulls them into a cache outside git. A test reads a local file when the cache has it and prints one skip line when it doesn't. `.github/workflows/corpus.yml` fetches the lot and runs every test over both tiers, on each push to main and on a PR that touches the corpus.

`cargo nextest run --all-features` runs the committed tier. For the local tier:

```sh
python3 scripts/corpus_fetch.py                # every local source
python3 scripts/corpus_fetch.py --tag access   # just the ones feeding a tag
python3 scripts/corpus_fetch.py --only loghub-2k
env GRIPPO_CORPUS=/data/corpus cargo nextest run --all-features
```

The cache is `$GRIPPO_CORPUS`, else `~/.cache/grippo-corpus`. loghub asks anyone who uses its logs to cite it: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu and Michael R. Lyu, 'Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics', ISSRE 2023. Its notice stays with the cache, never in git. `python3 fuzz/seed_from_corpus.py` seeds the `parsers`, `factory` and `framers` fuzz targets from the committed tier.

## Logs we produce

`own-syslog`, `own-httpd`, `own-nginx` and `own-zookeeper` are the output of real servers run in containers. `windows-lab` is PowerShell 5.1 and event log output from two Windows images. `lab-hec` is what the OpenTelemetry Collector's Splunk HEC exporter posted, and `lab-beats` is what Filebeat wrote, both run in containers pinned by digest over synthetic logs. We made them, so they're Apache-2.0 and need no upstream (`fetch = "own"` in the manifest). CI sees them, and it never sees fail2ban's or loghub's local samples, so they cover the same formats where a stock image exists.

`scripts/own_logs.py` builds four images pinned by digest: Debian trixie running sshd, postfix, dovecot, named, vsftpd, cron and rsyslog, then httpd, nginx and ZooKeeper. `scripts/own_logs/traffic.py` drives them the same way every run, from RFC 5737 and RFC 3849 addresses, and the logs are kept unchanged. rsyslog writes each program's lines as RFC 3164 with a PRI, as RFC 5424, and in the file format with no PRI. The run stops before it writes anything if a log holds an address or name outside those ranges and example.com, example.org and example.net.

```sh
python3 scripts/own_logs.py --work <empty dir> --rows rows.toml
python3 scripts/own_logs.py --reuse --work <that dir> --rows rows.toml   # check and write the kept logs again
```

A run gives new timestamps, process ids and session ids, so the committed files are one run and the manifest holds their sha256. `scripts/windows_lab_gen.ps1` runs as Administrator on a Windows image. `scripts/windows_lab.py` then swaps the machine name, domain SID and public addresses in the decoded text and writes it back with the same BOM and line ends, so the encodings are as Windows wrote them. `python3 scripts/corpus_fetch.py --check` re-hashes these files.

## Adding a source

Find it first. Other parser projects' test fixtures and published sample sets are the usual places. The manifest's rows show what's worked.

Then read the licence. Read the file in the repo itself, not the badge on the GitHub page, which says `NOASSERTION` for half of them. The rule is short:

- MIT and its curl variant, BSD, Apache-2.0, CC0, CC-BY, the Unicode licence (CLDR data) and SQLite's public-domain blessing can be committed. CC-BY needs a line saying what we changed, and the row's `changes` field is that line.
- A page that names no licence but says the data 'may be freely redistributed' can be committed too, as `LicenseRef-freely-redistributed` with the sentence quoted in `licence_read`. NASA's 1995 web log is the one case, its client hosts swapped for stand-ins first.
- GPL, research-only, a product's own licence terms and anything unclear stay local. They never go in git, trimmed or not.
- Nothing under a source-available licence that limits competing use, either tier.

Every committed source's licence text goes under `LICENSES/<project>-<licence>.txt`, as `gitleaks-MIT.txt` does, and the row's `licence_file` names it. That file and the row's name, URL and `changes` are the attribution. NOTICE gets a line only where the licence demands one: an Apache-2.0 project whose own NOTICE file has notices that cover what we take. That row says `needs_notice = true` and holds the notices in `notice`, and the licence test checks NOTICE carries them. NOTICE itself is the owner's to edit.

Gzip a sample over about 100 KB: `gzip = true` on the row, and the fetch script packs it.

Add the row. Pin `ref` to a commit, never a branch. Tag each file with the format names the tests iterate by (`syslog`, `cef`, `access`, `json` and so on, the full set is in the manifest). Say what `keep` takes: `all`, `all drop 10-20` to leave out lines 10 to 20, `head 400` for the first 400 lines, or `extract NAME` for an extract rule in the fetch script, which turns something like a Go test file into one record a line. `extract lines grep TEXT` keeps the lines holding TEXT. Leave `sha256` as 64 zeros, run `python3 scripts/corpus_fetch.py --only <id> --check`, and copy the real hash out of the error. A committed file is written by the same rule, so `--check` keeps telling you if upstream moved or the copy drifted.

## A test over the corpus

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

`for_each_record` hands you each line of a line file, or the whole of a file tagged as a document. `Tally::caught` catches a panic and holds no time, because an elapsed budget on one call fails whenever a shared host stalls the process. Cost is held by `Tally::scales`: it joins copies of the longest record into an input of about 1 KB and one 32 times longer, runs each 5 times alternately, and fails when the fastest long run costs more than 256 times the fastest short one. Linear work costs 32 times, work that rereads the input from each position 1,024. `Join` says how copies go together: on one line, on their own lines, as a JSON array, or in whatever wrapper the format needs. A format that stops reading at the first record costs the same at both lengths and passes. Where the code counts work units, as grok's steps do, `Tally::scales_work` takes the units instead of the time and fails when the long input changes the outcome or spends 40 times the units or more. Time can't fail it, so a stalled host doesn't. Where the code has a work budget, a test asserts the budget wasn't spent instead. `Tally::finish` fails on any problem, and on a file whose hit count fell more than 5 percent below its floor in `tests/corpus/hits.toml`. A new file with no floor fails too, and prints the row to add.

What a test may assert on real data is what holds for any input:

- no panic, and a cost that grows in proportion to the input
- a typed answer: a match, a no-match or an error, never an abort
- a field written back through the parser's own escape reads back the same
- agreement with a reference engine where we have one: the regex a grok pattern expands to, the regex crate for strmatch, cel for CEL, ua-parser for user agents, serde_json for JSON, jiff for ISO timestamps
- the same answer alone and mid-stream, and the same records at any read size
- the hit floor

What it may not assert is golden output. A real line's fields aren't ours to bless, and a golden file just freezes whatever the parser did the day it was written.

Each test also feeds the parser two mutations of every record, a stray 0xff in the middle and the record cut in half. That's a framing boundary and a bad code page, the two things real streams do most.

## When real data breaks a parser

It's a bug in the parser. Keep the line.

Fix the parser, and add the line as a hand-written case beside the fix so the reason is on record. If the fix has to wait, put the line in an `#[ignore]` test whose reason names the bug and the source line, and let the corpus loop skip that one record. Never trim the line out of the corpus and never loosen the check to make it pass.

## Hostile input

`crates/grippo/tests/hostile_input.rs` runs every format the build has, and an instance of each one that builds only from settings, over hostile rows on a worker's stack with its bytes counted. A corpus record over its bound on a chain that reaches grok is parsed again, and passes when that warm parse is in bound, because grok's lazy DFA cache grows on a thread up to 2 MiB as records reach new states. Its growth checks count user-space instructions. A host that gives no count (a VM with no PMU, or `perf_event_paranoid` above 2) skips each one with a `SKIPPED` line and a running total. With `GRIPPO_REQUIRE_PMU` set a skip is a failure, so the bench host can't pass a growth check it never ran. The local gate sets it, because the build hosts have a PMU. Hosted CI runners have none, so CI skips every growth check and the local gate is where they run.

## Gaps

Where the corpus is still thin, and what we tried:

- GELF. No real GELF messages under a licence we can ship. go-gelf holds its samples inside Go code and last released in 2023, and a log shipper's GELF test builds its own. The gelf parser runs over the real JSON records instead, which checks it doesn't fall over and nothing more.
- W3C with quoted values. IIS writes `+` for a space, so the two IIS logs in the corpus hold no quote, and a proxy's quoted `cs(User-Agent)` is read from hand-written rows only.
- CRI. 29 lines, lifted from the container parser tests of the OpenTelemetry Collector and a log shipper. Nobody publishes a raw CRI log file.
- Protobuf. One OTLP logs export. The protobuf conformance suite is binary and lives in a 254 MB repo, so it's not in yet.
- compose. It has no input format of its own. Its parts are the field scanners, which the corpus does cover.
- Java and strftime date patterns. Those corpora are patterns, not data, and still come in through `GRIPPO_JAVA_DATE_FORMATS` and `GRIPPO_STRFTIME_DATE_FORMATS`.
