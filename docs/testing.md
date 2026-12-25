# Testing

A test here counts when its area runs on real data someone else wrote. Hand-written strings don't cut it on their own.

Hand-written strings test what the author imagined. Real logs carry what nobody imagined: a Windows-1252 byte inside a firewall message, a CEF value with `\=` in it, a 20 KB structured-data block, a scanner's `\x16\x03` where the request line should be.

So every area runs a `for_each_record` loop over at least one real source: each parser, framing, grok and its stock formats, the [field scanners](field.md), `strmatch`, scrub, CEL, JSON, XML, time, convert, uri, ua, domain and the decoders. Hand-written cases are still welcome. They're fast, they pin one specific case, and they say exactly what broke. They're never the primary or only data for an area.

`logtriage`'s samples are made up, as its README says, so they never count as an area's real source. It's the one committed source of AWS load balancer, S3, VPC flow and W3C logs.

A change to an area that has no real source isn't done. Find one, or say in the PR which sources you tried and why none fit.

For the servers whose logs we make, scrub labels, hostile input and the gaps in the corpus, see [what each area's tests check](testing-reference.md).

## The corpus

The corpus sits in `crates/grippo-bench/benches/instr/fixtures/`, inside the bench crate, so that crate's git tree id changes with any fixture and with nothing else. Its `manifest.toml` lists every source: where it came from, the commit it's pinned to, the sha256 of each file, the licence we read and the format tags it feeds. It's the one place to look.

There are two tiers.

- Committed. Sources live under `<id>/` beside the manifest, and CI reads them with no network. A big sample is kept gzipped and `for_each_record` unpacks it through flate2, so a test never knows. Small text stays plain so a diff reads. A test caps each source at 512 KiB and the lot at 5 MiB, a gzipped file counted at its packed size. No Git LFS.
- Local. Sources we can't ship ('you can read it, you can't hand it on'), such as fail2ban's test logs (GPL-2.0) and loghub's 2k samples (research use only). The real logs behind the published speed figures are here too, because they're big. `scripts/corpus_fetch.py` pulls them into a cache outside git. A test reads a local file when the cache has it and prints one skip line when it doesn't.

`cargo nextest run --all-features` runs the committed tier. For the local tier:

```sh
python3 scripts/corpus_fetch.py                # every local source
python3 scripts/corpus_fetch.py --tag access   # just the ones feeding a tag
python3 scripts/corpus_fetch.py --only loghub-2k
cargo nextest run --all-features
```

The whole tier is about 225 MB to download and takes a few minutes. A cache filled before the manifest last grew still works: a test reads the files it holds, and the corpus counts leave the local tier out until you fetch the rest. A real log cut by an older fetch script stops the test or bench that reads it, and fetching again mends it.

The cache is `$GRIPPO_CORPUS`, else `~/.cache/grippo-corpus`. loghub asks anyone who uses its logs to cite it: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu and Michael R. Lyu, 'Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics', ISSRE 2023. Its notice stays with the cache, never in git. `python3 fuzz/seed_from_corpus.py` seeds the `parsers`, `factory` and `framers` fuzz targets from the committed tier.

The `corpus` workflow fetches the local tier and runs every test over both tiers. It runs on each push to main and beta, and on a pull request that touches the corpus, the hit floors, the fetch script or the workflow. The `corpus-upstream` workflow re-checks every source against its upstream each week and opens an issue when one has moved. Pull requests aren't blocked by it, because they check the cached copies by sha256.

## Reading the licence

Read the file in the repo itself, not the badge on the GitHub page, which often says `NOASSERTION`. The rule is short:

- MIT and its curl variant, BSD, Apache-2.0, CC0, CC-BY, the Unicode licence (CLDR data) and SQLite's public-domain blessing can be committed. CC-BY needs a line saying what we changed, and the row's `changes` field is that line.
- A page that names no licence but says the data 'may be freely redistributed' can be committed too, as `LicenseRef-freely-redistributed` with the sentence quoted in `licence_read`. NASA's web log is the one case, its client hosts swapped for stand-ins first.
- GPL, research-only, a product's own licence terms and anything unclear stay local. They never go in git, trimmed or not.
- Nothing under a source-available licence that limits competing use, either tier.

Every committed source's licence text goes under `LICENSES/<project>-<licence>.txt`, as `gitleaks-MIT.txt` does, and the row's `licence_file` names it. That file and the row's name, URL and `changes` are the attribution. NOTICE gets a line only where the licence demands one: an Apache-2.0 project whose own NOTICE file has notices that cover what we take. That row says `needs_notice = true` and holds the notices in `notice`, and the licence test checks NOTICE carries them. NOTICE itself is the owner's to edit.

## Sizing up a log

A big log isn't always a varied one. [LogReducer](https://github.com/hyperi-io/logreducer), our open source log sampler, keeps a couple of examples of each pattern it finds:

```sh
uvx --python 3.14 logreducer auth.log --stats --max-patterns 20000 -o reduced.txt
```

It cut SecRepo's `auth.log` from 86,839 lines to 3,847. Leave `--max-patterns` out and it stops at 500 patterns.

- Pattern tests can run on the reduced lines.
- Benches run on the full log, because its repeats and order change the time.
- Commit the full file or the part its row's `keep` names, so `--check` can rebuild it.

## Adding a source

Find it first. Other parser projects' test fixtures and published sample sets are the usual places. The manifest's rows show what's worked. Read its licence as [Reading the licence](#reading-the-licence) says, then add the row.

Gzip a sample over about 100 KB: `gzip = true` on the row. The fetch script writes only the local tier, so a committed file is copied into `<id>/` in the corpus as the row builds it, gzipped where the row says.

Add the row. Pin `ref` to a commit, never a branch. Tag each file with the format names the tests iterate by (`syslog`, `cef`, `access`, `json` and so on, the full set is in the manifest). A file no format test should read gets the tag of its kind alone, such as `commands`, `http-headers`, `held-json`, `prose`, `names`, `versions` or `sizes`, and no `format`. Some code has to name the tag, or a test fails. Say what `keep` takes:

- `all`
- `all drop 10-20` to leave out lines 10 to 20
- `head 400` for the first 400 lines
- `extract NAME` for an extract rule in the fetch script, which turns something like a Go test file into one record a line
- `extract lines grep TEXT` to keep the lines holding TEXT, or `match REGEX` for the lines a regex finds
- `extract shell-lines` to join a command's `\` continued lines first
- `extract rst-json` for each JSON block of a reStructuredText page, one a line
- `extract log-lines` for each line of a log
- `extract splunk-raw` for the events of a Splunk JSON export, or `extract find REGEX` for each text a regex finds in a file that isn't lines
- `spread 4000` after an extract, to keep at most that many lines, taken evenly from the whole file

An extract of a log (`log-lines`, `nasa-anon`, `splunk-raw`, `find`, `json-array`) keeps its repeats and order for the benches. Any other extract is a set of patterns for the tests, so it drops repeats.

A row can read part of a download. `member = "logs/auth.log*"` names the files to take out of a tar or zip, and `range = "0-2999999"` fetches those bytes alone. The row's `sha256` is then the hash of that range. A `real-` row gives `bytes`, the size of what it keeps, which a cached copy is held to.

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

- It joins copies of the longest record into an input of about 1 KB, at least four copies, and one 32 times longer, and counts the user-space instructions each takes. A record over 4 KiB isn't grown.
- It fails when the long input takes 256 times the short one or more, the short one counted as at least 4,000. Linear work takes 32 times, and work that rereads the input from each position 1,024.
- A host with no instruction counter checks only for a panic, as the [other growth checks](testing-reference.md#hostile-input) do.
- `Join` says how copies go together: on one line, on their own lines, as a JSON array, or in whatever wrapper the format needs. A format that stops reading at the first record costs the same at both lengths and passes.
- Where the code counts work units, as grok's steps do, `Tally::scales_work` takes the units instead of instructions. It fails when the long input changes the outcome or spends 40 times the units or more, on every host.
- Where the code has a work budget, a test asserts the budget wasn't spent instead.

`Tally::finish` fails on any problem, and on a file whose hit count fell more than 5% below its floor in `crates/grippo-testkit/hits.toml`. A new file with no floor fails too, and prints the row to add.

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

See [CONTRIBUTING](../CONTRIBUTING.md) for the gates a change runs before it merges.
