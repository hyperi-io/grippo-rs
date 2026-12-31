# Changelog

Rendered by CI and committed back at the end of a release -- do not edit by
hand. Release notes also appear on the GitHub Releases page, one per tag.

## [0.5.13](https://github.com/hyperi-io/grippo-rs/compare/v0.5.12...v0.5.13) (2026-12-31)

### Bug Fixes

* grippo 0.5.13, the pickup release ([9d6559e](https://github.com/hyperi-io/grippo-rs/commit/9d6559e6e364a36f40425cf26ffe01d1a9509d7f))


<!-- doc-age: history -->
0.5.13 is the pickup release. Already using the regex or grok crate, or Python's `re`, `regex` or `pygrok`? Change the import and keep the rest of your code.

```rust
use grippo::regex::Regex; // was regex::Regex
use grippo::grok_crate::Grok; // was grok::Grok
```

```python
from grippo import re  # was: import re
from grippo import regex  # was: import regex
from grippo.pygrok import Grok  # was: from pygrok import Grok
```

`grippo::grok_crate` is added in 0.5.13. It has the grok crate's API, its 320 default patterns and its answers. Your build stops compiling Oniguruma, a C library. A pattern it can't read the same way is refused when you compile it. [Moving from the grok crate](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok-crate.md) lists those and the speed of each row.

`grippo.pygrok` and `grippo.regex` are added in 0.5.13. `grippo.pygrok` has pygrok 1.0.0's `Grok`, default patterns and answers. `grippo.regex` has the API of the third-party `regex` package. Keep `regex` installed for both: it runs the patterns grippo doesn't. [Moving from pygrok](https://github.com/hyperi-io/grippo-rs/blob/main/docs/pygrok.md) and [in place of `regex`](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md#in-place-of-regex) have the speed of each and what stays on `regex`.

The swaps are the quick way to move code you have. New code gets more from [grippo's own API](https://github.com/hyperi-io/grippo-rs#grok-and-regex).

## Fixed

- An error message cuts a name over 64 bytes and puts `...` after it. A refused document with a very long name gave a message several times its size. The error's fields hold the whole name.
- `aws_s3` reads a line with two spaces between columns, as 0.5.10 did.
- `aws_s3` refuses JSON text that holds an S3 line. It took it for one.
- A search of a `str` from a given byte no longer returns a match that splits a character.
- A long list of grok patterns uses less memory on a line none of them match.
- A Java date pattern with both `H` and `h` reads the time. Without an `a` it read midnight.
- A Java date pattern that reads one number twice refuses a text where the two values differ.
- A Java date pattern with an offset and a region, such as `2026-11-01T01:30:00-05:00[America/New_York]`, takes the offset. It took the region's first 01:30, an hour out.
- In Python, a `width` or `prefix_len` out of range is a `ValueError` at any size.
- The Python wheel holds the licence of each piece of code copied into grippo.

## Faster

Each figure is instructions against 0.5.12, on the same input.

- `contains` on a JSON string that holds JSON takes 16% fewer.
- A 256 KB syslog file read as INI takes 23% fewer.

More in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0513).

## [0.5.12](https://github.com/hyperi-io/grippo-rs/compare/v0.5.11...v0.5.12) (2026-12-26)

### Bug Fixes

* grippo 0.5.12 ([aa9a3ae](https://github.com/hyperi-io/grippo-rs/commit/aa9a3ae4b31ca54ac9f35967d7ad5f3d63a21b5d))


<!-- doc-age: history -->
0.5.12 mends what 0.5.11 slowed down and masks a few credentials it showed. Nothing in your code has to change.

## Faster

Each figure is instructions against 0.5.11, on the same input.

- Scrubbing JSON as text takes 12% to 14% fewer.
- Masking 256 KB of CSV, TOML, XML or URL text with `mask_text` takes 43% to 55% fewer. A single line saves 1% to 37%.
- A quoted field holding hundreds of credentials with written `\n` between them, such as a dumped environment, is read once. In 0.5.11 one of 128 KB took over 4 seconds.
- The secret rules take 9% to 21% fewer on CSV, TOML, INI, syslog and key=value logs.
- In Python and Rust, a matcher with a lookaround or a backreference no longer checks a whole string first, if grippo can prove it never matches empty text.
- Properties and `.env` files with a repeated key are read once. They were read twice.

## Scrub masks these now

- A credential in quotes after an auth scheme, under a key ending in an ASCII letter, digit, `-` or `_`, as in `X-Upstream: Basic "dXNlcjpwYXNz"`.
- A bearer token between three quotes with a space inside, as in `Bearer """a b"""`.
- Every line of a here-string given straight to `ConvertTo-SecureString`.

## Docs

- `\d` and `\w` in Python: which versions run them on grippo and which on `re`.
- To send only part of a text, scrub all of it and then cut the result.

More in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0512).

## [0.5.11](https://github.com/hyperi-io/grippo-rs/compare/v0.5.10...v0.5.11) (2026-12-26)

### Bug Fixes

* **bench:** compare against regex as it ships ([1ca0a33](https://github.com/hyperi-io/grippo-rs/commit/1ca0a338f7747a8ff16f9e41356bf5f865b67da9))
* grippo 0.5.11, the einstein-rule release ([4fdef35](https://github.com/hyperi-io/grippo-rs/commit/4fdef355ad9f1c5c4c92fd13e317ce765c5b9390)), closes [#11](https://github.com/hyperi-io/grippo-rs/issues/11) [#274](https://github.com/hyperi-io/grippo-rs/issues/274) [#282](https://github.com/hyperi-io/grippo-rs/issues/282), references [#11](https://github.com/hyperi-io/grippo-rs/issues/11) [#282](https://github.com/hyperi-io/grippo-rs/issues/282) [#275](https://github.com/hyperi-io/grippo-rs/issues/275) [#274](https://github.com/hyperi-io/grippo-rs/issues/274) [#275](https://github.com/hyperi-io/grippo-rs/issues/275)


<!-- doc-age: history -->
> "the supreme goal of all theory is to make the irreducible basic elements as simple and as few as possible without having to surrender the adequate representation of a single datum of experience"
>
> Albert Einstein, "On the Method of Theoretical Physics", Herbert Spencer Lecture, Oxford, 10 June 1933

This release removes copied code, most of it in scrub, and mends the wrong answers that turned up on the way.

## Simpler

- Scrub's code is about 1,800 lines shorter. One reader takes every quoted value and one writer makes each mask.
- Epoch counts, closing quotes and backslash escapes each have one reader.
- The generated stock grok parsers are about 2,500 lines shorter.

## Fewer instructions

Each figure is against 0.5.10, on the same input.

- Reading a JSON log record takes 12% to 42% fewer.
- Scrubbing a line of text takes 9% to 74% fewer.
- CSV takes 19% to 37% fewer and W3C logs 13% to 19%.
- A syslog time with no year takes 61% fewer where grippo works the year out.
- A grok list takes 24% to 83% fewer on web access logs it matches and 11% to 35% fewer on sshd logs. A grok pattern that starts with fixed text takes 9% to 46% fewer.
- A chain of character runs and literals that starts with `^`, such as `^([a-z]+)=([0-9]+)`, reads ASCII text with no regex engine. Without the `^`, and for text between two markers, grippo tries the same way first and hands the engine only the lines that need it.
- A CEL filter stops reading a JSON record once its answer is known. In Python a filter on a dict reads only the fields it names.

The How fast tables rest on public logs, each pinned to its download so you can check them.

[This table](https://github.com/hyperi-io/grippo-rs/blob/main/docs/success-table.md) lists every bench row that costs over 2% more. These are the ones you may notice. A `StrMatcherSet` takes 1.4 to 2.2 times the instructions to build, so build it once and keep it. Scrubbing a record with nothing to mask takes 2% to 5% more. Two of the grok lists we time take 7% and 8% more, and an sshd line that no pattern in the list matches takes 14% to 22% more.

## Fixed

- A credential under an empty one, as in a header dump with a blank `X-Api-Key:` above `Authorization:`, is masked.
- A token in double quotes after `Bearer` is masked, as Rust's `{:?}` writes it: `Bearer "x"` or `Bearer Some("x")`.
- A private key cut off part way is masked to its last line, behind a log prefix too.
- `kv` keeps a lone backslash in a quoted value, so `user="ACME\bob"` reads as `ACME\bob`. It read as `ACMEbob`.
- An address after a written `\u003c`, as Go writes `<` in JSON, is masked whole and the JSON stays valid.
- Scrubbing a deeply nested record takes time in step with its size. So does reading XML with broken markup, which is rejected as it arrives.

## New

- `from grippo import re` stands in for Python's `re`.
- The `regex` feature adds `grippo::regex`, with the regex crate's API.
- Your own grok fields, CEL functions and personal data checks.
- Text helpers for white space, `${NAME}` references, letter cases and yes/no words.
- Version numbers: `%{SEMVER}` in grok and Kubernetes' `semver()` functions in CEL. Every Python wheel has them and Rust has them behind the `semver` feature. The CEL ones need the cel fallback on.
- A score out of 10 on the field scanners and small readers.
- In Python, `import grippo` warns when the glibc x86_64 wheel is on a CPU without AVX2, which it needs.

## What you have to do

- **Build every pattern and plan you run.** Some that built before now fail, such as a possessive `a++a` under the Oniguruma dialect or a plan whose `fallback` hid a last hop that never ran.
- **Run your logs through scrub and compare.** Some values are masked that weren't, and some are left that were masked.
- **Check inputs you expect to be read.** More broken XML, JSON and framing is rejected, and `ZoneNames` rejects offsets past 18 hours.
- **Java-style dates:** `N` is now nanoseconds since midnight, so write `SSS` for milliseconds or `n` for nanoseconds within the second.
- **Alerts on `grippo_strmatch_regex_fallback_total`:** it counts only the matchers that build on a regex engine, the backtracking one included.
- **Rust sinks:** pass `Fields::rollback` what `mark()` gave.

The changed answers, with examples, are in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0511).

## [0.5.10](https://github.com/hyperi-io/grippo-rs/compare/v0.5.9...v0.5.10) (2026-12-22)

### Bug Fixes

* grippo 0.5.10, the sandline release ([fb70063](https://github.com/hyperi-io/grippo-rs/commit/fb70063bbfa4d984f87de9fbb128fd3057e2c611)), closes [#257](https://github.com/hyperi-io/grippo-rs/issues/257) [#257](https://github.com/hyperi-io/grippo-rs/issues/257)

## [0.5.9](https://github.com/hyperi-io/grippo-rs/compare/v0.5.8...v0.5.9) (2026-12-20)

### Bug Fixes

* grippo 0.5.9 ([a0209fd](https://github.com/hyperi-io/grippo-rs/commit/a0209fdcb52da9a5f2ce20a265975bac490592a3)), closes [#196](https://github.com/hyperi-io/grippo-rs/issues/196)

## [0.5.8](https://github.com/hyperi-io/grippo-rs/compare/v0.5.7...v0.5.8) (2026-12-20)

### Bug Fixes

* grippo 0.5.8 ([10f1b9f](https://github.com/hyperi-io/grippo-rs/commit/10f1b9f0175371219baf4e0bc96429bc6363f79d)), closes [#198](https://github.com/hyperi-io/grippo-rs/issues/198) [#200](https://github.com/hyperi-io/grippo-rs/issues/200) [#196](https://github.com/hyperi-io/grippo-rs/issues/196)

## [0.5.7](https://github.com/hyperi-io/grippo-rs/compare/v0.5.6...v0.5.7) (2026-12-20)

### Bug Fixes

* grippo 0.5.7 ([4685e65](https://github.com/hyperi-io/grippo-rs/commit/4685e6547ea318d66b3c53a59efc90a4892de7db)), closes [#222](https://github.com/hyperi-io/grippo-rs/issues/222) [#212](https://github.com/hyperi-io/grippo-rs/issues/212) [#27](https://github.com/hyperi-io/grippo-rs/issues/27) [#267](https://github.com/hyperi-io/grippo-rs/issues/267)

## [0.5.6](https://github.com/hyperi-io/grippo-rs/compare/v0.5.5...v0.5.6) (2026-12-19)

### Bug Fixes

* grippo 0.5.6 ([84d7f0f](https://github.com/hyperi-io/grippo-rs/commit/84d7f0f7115446fc514c45fa58e4213cf116340f))

## [0.5.5](https://github.com/hyperi-io/grippo-rs/compare/v0.5.4...v0.5.5) (2026-12-19)

### Bug Fixes

* grippo 0.5.5 ([7858d06](https://github.com/hyperi-io/grippo-rs/commit/7858d069295b7052f8ba20b82c0202ad3f808a5b))

## [0.5.4](https://github.com/hyperi-io/grippo-rs/compare/v0.5.3...v0.5.4) (2026-12-18)

### Bug Fixes

* grippo 0.5.4 ([a97ad6c](https://github.com/hyperi-io/grippo-rs/commit/a97ad6ce6fad0b1ab34f437ccad4115a9fdf7b37))

## [0.5.3](https://github.com/hyperi-io/grippo-rs/compare/v0.5.2...v0.5.3) (2026-12-17)

### Bug Fixes

* grippo 0.5.3 ([840c827](https://github.com/hyperi-io/grippo-rs/commit/840c8273644a0d702e9035210c8114360e99a1c9))

## [0.5.2](https://github.com/hyperi-io/grippo-rs/compare/v0.5.1...v0.5.2) (2026-12-17)

### Bug Fixes

* grippo 0.5.2 ([55e4980](https://github.com/hyperi-io/grippo-rs/commit/55e49804ef30ca050bde313a474792a1d2aceb9c))

## [0.5.1](https://github.com/hyperi-io/grippo-rs/compare/v0.5.0...v0.5.1) (2026-12-17)

### Bug Fixes

* grippo 0.5.1 ([5dc75c2](https://github.com/hyperi-io/grippo-rs/commit/5dc75c22034b5497c88210396a7baecb6ae0121a))
* **py:** scrub a bare credential pair once ([11416df](https://github.com/hyperi-io/grippo-rs/commit/11416df1c987e6c151f47c2ca7b60802ec6e75fe))

## [0.4.8](https://github.com/hyperi-io/grippo-rs/compare/v0.4.7...v0.4.8) (2026-12-12)

### Bug Fixes

* preserve object array elements in tree formats ([#195](https://github.com/hyperi-io/grippo-rs/issues/195)) ([c48dbcc](https://github.com/hyperi-io/grippo-rs/commit/c48dbcc56ab86669710048664c7ed07bf86a2bc6))

## [0.4.7](https://github.com/hyperi-io/grippo-rs/compare/v0.4.6...v0.4.7) (2026-12-12)

### Bug Fixes

* mask values after credential names ([7cfc037](https://github.com/hyperi-io/grippo-rs/commit/7cfc037f8cd08f229fe2e65525475e8345b6de74))

## [0.4.6](https://github.com/hyperi-io/grippo-rs/compare/v0.4.5...v0.4.6) (2026-12-12)

### Bug Fixes

* **scrub:** mask values after -Password prefixes in text ([#145](https://github.com/hyperi-io/grippo-rs/issues/145)) ([b4ef330](https://github.com/hyperi-io/grippo-rs/commit/b4ef3306791b5d23896dd25fb85f5f47e81dedf8))
* **xml:** keep attributes with the same local name ([#163](https://github.com/hyperi-io/grippo-rs/issues/163)) ([ed90c8d](https://github.com/hyperi-io/grippo-rs/commit/ed90c8dbe866c577bab5af7c4c0b5fbdd218b666))

## [0.4.5](https://github.com/hyperi-io/grippo-rs/compare/v0.4.4...v0.4.5) (2026-12-11)

### Bug Fixes

* fetch gitleaks rules only from GitHub over https ([#131](https://github.com/hyperi-io/grippo-rs/issues/131)) ([0fe595b](https://github.com/hyperi-io/grippo-rs/commit/0fe595b6e0a2b6582fc340611eb13de220d9ae8a))
* mask after --dbpass and -rootpw in text and fields ([#125](https://github.com/hyperi-io/grippo-rs/issues/125)) ([ba11cca](https://github.com/hyperi-io/grippo-rs/commit/ba11cca1e684f11b6fafeebb3b2b089d912e686d)), closes [#19](https://github.com/hyperi-io/grippo-rs/issues/19) [#19](https://github.com/hyperi-io/grippo-rs/issues/19)

### Performance Improvements

* lowercase ASCII runs without decoding them ([#133](https://github.com/hyperi-io/grippo-rs/issues/133)) ([80fd5b4](https://github.com/hyperi-io/grippo-rs/commit/80fd5b4e99733cc6fc7a8fe55614560d2d98c3e2))
* match each argument's flag name once ([db5a7de](https://github.com/hyperi-io/grippo-rs/commit/db5a7de1e85db7a3f43d7095c71d97c10d0ec633))
* treat $ after a greedy class repeat as end of input ([#126](https://github.com/hyperi-io/grippo-rs/issues/126)) ([cdb11cc](https://github.com/hyperi-io/grippo-rs/commit/cdb11cc07ee68041e5272421dea342189d03c97e))
* use one look search for PCRE2 and Python $ ([56b219b](https://github.com/hyperi-io/grippo-rs/commit/56b219b06b260122ec14752e3646f65c4a446b9a))

## [0.4.4](https://github.com/hyperi-io/grippo-rs/compare/v0.4.3...v0.4.4) (2026-12-11)

### Bug Fixes

* count instructions in the masking linearity test ([a68fd76](https://github.com/hyperi-io/grippo-rs/commit/a68fd768c58565c6edbeb8bd91d6af68a84efd3b))
* document opt-in net user password rule ([2036c34](https://github.com/hyperi-io/grippo-rs/commit/2036c349a9133e01edd2ce40d611154f28dc9846))
* mask passwords after words ending in pass or pw ([3c6ce42](https://github.com/hyperi-io/grippo-rs/commit/3c6ce427268ca5a0c50ac9f69acd42e8ecf246df))
* mask PowerShell dash flags in text and records ([fb0fbbf](https://github.com/hyperi-io/grippo-rs/commit/fb0fbbfa32416ff70495db917cf2b49d670b7ac6))
* mask sc.exe's password= value and keep args after inline values ([a49c5f4](https://github.com/hyperi-io/grippo-rs/commit/a49c5f44e33d71f05e8a04ba7c79ad7734488a37))
* mask the whole credential in typographic quotes ([9295f67](https://github.com/hyperi-io/grippo-rs/commit/9295f67098da62c8462b4aec328bc8cb4ba5e5ec))
* match Python and Java possessive repeat semantics ([d5ed210](https://github.com/hyperi-io/grippo-rs/commit/d5ed210b2625de87660466fb461e3bf36af4e3c2))
* retry corpus downloads and keep the cache ([4d5d889](https://github.com/hyperi-io/grippo-rs/commit/4d5d88995397af05b8050a3788e8bc3a9fe249d2))
* run PCRE2's multi-line ^ and $ on the regex tier ([0232a62](https://github.com/hyperi-io/grippo-rs/commit/0232a62c7f709226daefcb873dd9f97e4cf02efa))
* search start-anchored literal sets in one pass ([43ce49c](https://github.com/hyperi-io/grippo-rs/commit/43ce49c2e45bb5dd9f1342fcadb619b72736a68b))
* use the regex engine for end-anchored literal sets ([07cfa6c](https://github.com/hyperi-io/grippo-rs/commit/07cfa6ca9f7549a1ca50c8c9239eac7031b02868))

## [0.4.3](https://github.com/hyperi-io/grippo-rs/compare/v0.4.2...v0.4.3) (2026-12-10)

### Bug Fixes

* make repeats possessive where PCRE2 does ([a203b09](https://github.com/hyperi-io/grippo-rs/commit/a203b0909b352b95941f66429cf9e765177adf72))

### Performance Improvements

* cache text and PII checks for record names ([df7a531](https://github.com/hyperi-io/grippo-rs/commit/df7a531c591656099202b6f884bf403192067f87))

## [0.4.2](https://github.com/hyperi-io/grippo-rs/compare/v0.4.1...v0.4.2) (2026-12-09)

### Bug Fixes

* check log exemptions across the whole record ([4da8dc9](https://github.com/hyperi-io/grippo-rs/commit/4da8dc9ac5753975bf474dad423f371d7a6a5e80))
* return Limit for cel text nested past 96 brackets ([2f5f530](https://github.com/hyperi-io/grippo-rs/commit/2f5f5306aa782fa5dd32dacfdd38eb8c898f9b8e))
* take CI runners from hyperi-ci's runner map ([b0e2cdf](https://github.com/hyperi-io/grippo-rs/commit/b0e2cdfd3570d5a62437cbd54666c0691cb98d7f))

## [0.4.1](https://github.com/hyperi-io/grippo-rs/compare/v0.4.0...v0.4.1) (2026-12-09)

### Bug Fixes

* escape custom masks inside JSON strings ([180749a](https://github.com/hyperi-io/grippo-rs/commit/180749a6bdd47f172aa0cdceb6676bd11d8b6a54))
* keep exceptions through any depth of renamed containers ([4e48ce7](https://github.com/hyperi-io/grippo-rs/commit/4e48ce725f48bb10b0b6502a4ae6e1bcc9bb5a3d))
* keep manual tests out of the nightly full tier ([50fdd09](https://github.com/hyperi-io/grippo-rs/commit/50fdd09ea1889fcd269291b4c501ac347b6bdc2f))
* mask a flag's whole shell argument ([0f9ff9c](https://github.com/hyperi-io/grippo-rs/commit/0f9ff9ca19db9c36011aa261d0d85648bddd7f70))
* mask a shell-escaped quote inside a flag value ([150f54d](https://github.com/hyperi-io/grippo-rs/commit/150f54d7790b547626b89a5fd3b8526d2f5cb5d8))

## [0.4.0](https://github.com/hyperi-io/grippo-rs/releases/tag/v0.4.0) (2026-12-08)

0.4.0 is the first stable release. Versions before 0.4.0 were early betas (mostly for internal use) and are yanked.

grippo parses, matches and scrubs log and event data. grippo breaks down regex and grok patterns into typed primitives for each sub-pattern. CEL expressions run over the parsed records.

Since 0.3.1:

* grippo ships as one crate. The grippo-* sub-crates are modules. Crates using grippo's macros need a direct dependency on grippo-macros.
* Scrub masks every value in a header pair list. It fails closed on unbalanced containers. The list or object after a credential key is no longer leaked.
* Credential and PII rules are strict by default. No region-specific identifier rules.
* CEL evaluation uses jiff timestamps. It runs 48 to 158 times as fast as cel 0.16.1's interpreter on small records.
* docs/scrub.md lists the credential layouts scrub doesn't find yet ([#21](https://github.com/hyperi-io/grippo-rs/issues/21)).

Layered scrubs and XML mounts leaked data in 0.3.0 and 0.3.1. No known consumer uses them. If you do, upgrade to 0.4.0. Fixed:

* XML selector mounts were skipped entirely.
* An element named for a credential kept its attributes.
* Mixed text, comments, processing instructions, the XML declaration and element names went unscanned.
* Keyed values inside a layer went unscanned.

Affected calls - scrub_layered_bytes and the XML scrub paths. Upgrading from 0.3 - [docs/upgrading.md](docs/upgrading.md).

## [0.3.1](https://github.com/hyperi-io/grippo-rs/compare/v0.3.0...v0.3.1) (2026-12-04)

### Bug Fixes

* fail closed when a layer path holds multiple values ([605e8df](https://github.com/hyperi-io/grippo-rs/commit/605e8df881902e4e1f1c440b8e922365047f955e))

## [0.3.0](https://github.com/hyperi-io/grippo-rs/compare/v0.2.4...v0.3.0) (2026-12-04)

### Features

* read PCRE2, JavaScript, Python and sed forms ([7b6cf17](https://github.com/hyperi-io/grippo-rs/commit/7b6cf174717c8653805141388d57ca95d6859638))
* read Python regex patterns ([9f0e88f](https://github.com/hyperi-io/grippo-rs/commit/9f0e88f69af3538e20472d2e05c7f50eb0eda9c3))
* read regex patterns in Java's dialect ([c9b4098](https://github.com/hyperi-io/grippo-rs/commit/c9b409837fe8cabe20ea2e78e097cdeb7f9f6e66))

### Bug Fixes

* add grok options for a wide IPV6 zone and atomic NUMBER ([18c091e](https://github.com/hyperi-io/grippo-rs/commit/18c091e7ff813bd4ae6b6d43235f092f52488bfe))
* add server and Windows logs to the corpus ([d60d74f](https://github.com/hyperi-io/grippo-rs/commit/d60d74fc6b16a433fea89d050403fa7c2e779fab))
* add str forms of find, captures and split ([3283dd6](https://github.com/hyperi-io/grippo-rs/commit/3283dd6e1e582503b14033a481ebcccf75ce24b5))
* build cost tests on non-x86_64 targets ([fe54b35](https://github.com/hyperi-io/grippo-rs/commit/fe54b3580df9c2ee5850a2760a0df1f03666213e))
* build grippo-py wheels for Intel Macs ([66efdc8](https://github.com/hyperi-io/grippo-rs/commit/66efdc889b5be9ab6aac3f85ba96fab15477e8bb))
* compile scrub rules once for multiple policies ([24e0e39](https://github.com/hyperi-io/grippo-rs/commit/24e0e398c6192a8cc92ecbccecc424534514639d))
* count budget units in the grok cost test ([68dfd19](https://github.com/hyperi-io/grippo-rs/commit/68dfd19e302c4a8ce2d89923f340ce667c729f98))
* count grok corpus cost in work units ([adfd832](https://github.com/hyperi-io/grippo-rs/commit/adfd8320dbab5e04a2906d84184955b7f3f3e389))
* count instructions on application workloads ([a736c1f](https://github.com/hyperi-io/grippo-rs/commit/a736c1f7ed3da1ebafe54122dff9fac3a220c5f5))
* expect no explain price off x86_64 ([e3e3ae5](https://github.com/hyperi-io/grippo-rs/commit/e3e3ae5f191cc716dff0354530a47ab998a16f3c))
* expose CSV keys, read JSON roots and keep XML text ([7d4494a](https://github.com/hyperi-io/grippo-rs/commit/7d4494aa11472435c8df065b37cd399ef90143ae))
* frame streams with grippo::io, sync by default and tokio opt-in ([b6df2aa](https://github.com/hyperi-io/grippo-rs/commit/b6df2aaff47ed7b7920c6a059a225d3d21237db5))
* keep scrubbed text and match non-ASCII text ([874f6d0](https://github.com/hyperi-io/grippo-rs/commit/874f6d0df28885640de32ec70df520e3ab7c9e9a))
* let Python classify CEL as Rust does ([00fc73c](https://github.com/hyperi-io/grippo-rs/commit/00fc73c245ecd4a7e559369ed6bd08991af7d5f0))
* let the instruction-count examples pass clippy ([a7a7e2c](https://github.com/hyperi-io/grippo-rs/commit/a7a7e2c138cfaee5a38975a8296e10130b0da0a6))
* mask credentials with Unicode separators, escapes and colour codes ([4aab0de](https://github.com/hyperi-io/grippo-rs/commit/4aab0de9ef1a745340b9e2b8e493cc4fe6f123dd))
* mask emails with an apostrophe and document input limits ([7a9c715](https://github.com/hyperi-io/grippo-rs/commit/7a9c7154dc28224d52f2da3ed210abb867f24675))
* mask malformed XML, layered records and fields ([a2a8174](https://github.com/hyperi-io/grippo-rs/commit/a2a817469d0f64d0f6a52f895aa6755630199156))
* match cel nesting limits ([c0ce766](https://github.com/hyperi-io/grippo-rs/commit/c0ce76610b87754792dfeaf2a618147af5e90f57))
* match grok character classes by dialect ([5efa8fe](https://github.com/hyperi-io/grippo-rs/commit/5efa8fe00a6a85932acc6d58c025fdb669df8db3))
* match look-alike credential names and mask malformed JSON ([3771f9c](https://github.com/hyperi-io/grippo-rs/commit/3771f9c1ba62dd834feeb725abf0617ec379e2b4))
* match lowered CEL behaviour to cel 0.16.1 ([c384101](https://github.com/hyperi-io/grippo-rs/commit/c384101d9f24c1892b16474c8f25b7ee23e81790))
* match upstream NUMBER and IPV4 lookarounds ([5eb5222](https://github.com/hyperi-io/grippo-rs/commit/5eb5222fdbc0318eb91d6aea51e8291b607c42d3))
* preserve kv write-back quotes and lowercase OTLP ids ([6bbd6ea](https://github.com/hyperi-io/grippo-rs/commit/6bbd6ea9b46c456552e8edcade345bc78e993124))
* quote a kv value so it can't close a key's quote ([c2e5153](https://github.com/hyperi-io/grippo-rs/commit/c2e51534eab22e09f8416c187acdd71ae6aabc38))
* read CRLF text and Windows time counts ([ae8beb6](https://github.com/hyperi-io/grippo-rs/commit/ae8beb6e870638ec1a4e0eae3bd56b22e66ce8d4))
* read dotted root keys as cel does, behind an option ([60de08f](https://github.com/hyperi-io/grippo-rs/commit/60de08fe6827a2dab9647482d8652f4c848a6a88))
* read number text in Exact and Cel modes ([180d69d](https://github.com/hyperi-io/grippo-rs/commit/180d69db2e755532446adecf061b21aff0be3dbd))
* read strptime formats using chrono's rules ([96a2095](https://github.com/hyperi-io/grippo-rs/commit/96a2095eedc792d6269371845cc8dcb32732e7c5))
* read UTF-16 streams with StreamConfig::encoding ([4549d07](https://github.com/hyperi-io/grippo-rs/commit/4549d07343c0e4101962add467d4b0e03ea3bfff))
* read UTF-16, code pages and rsyslog escapes ([eff73d1](https://github.com/hyperi-io/grippo-rs/commit/eff73d1f5a95a81ed998651e48339ad8d2e03a38)), closes [#011](https://github.com/hyperi-io/grippo-rs/issues/011)
* read Windows command lines as Windows does ([2d1d823](https://github.com/hyperi-io/grippo-rs/commit/2d1d823ead4c39bd086d931e94aa0ba2559e20f0))
* reject unknown scrub rule ids and add checked syslog PRI helpers ([c05fa89](https://github.com/hyperi-io/grippo-rs/commit/c05fa896ec2fa2abde8116158f81b636f86d0e9b))
* run rejected CEL on cel-rust ([2b512e8](https://github.com/hyperi-io/grippo-rs/commit/2b512e83bfeeccf77207f8c6598d5a5107346863))
* run the corpus tier under nextest ([83dcaad](https://github.com/hyperi-io/grippo-rs/commit/83dcaad1ee87b4cbd9c7277d4801c098fb66f4d5))
* stop grok panicking on non-ASCII pattern text ([d8cfdeb](https://github.com/hyperi-io/grippo-rs/commit/d8cfdeb2bc2dfb8a143c409f9d649d104d47ec82))
* support IPv6 in validation and syslog ([4a3a4c6](https://github.com/hyperi-io/grippo-rs/commit/4a3a4c63f3310b3d8ef360bcf04edec973d992db))
* test every corpus by work cost ([d9fa0fc](https://github.com/hyperi-io/grippo-rs/commit/d9fa0fcc2a01d788fea8f7cc75ac42b2bb461949))
* test grippo-py on Python 3.15 as well as 3.14 ([24712e6](https://github.com/hyperi-io/grippo-rs/commit/24712e6b88bf74c1e09922c431ead343c2a24853))
* test NaN ordering with a record that holds a double ([7eb0315](https://github.com/hyperi-io/grippo-rs/commit/7eb031597c12881741713e7f85ccb56757c9a397))
* use HMAC-SHA384 for 32 hex digit redaction tokens ([33467be](https://github.com/hyperi-io/grippo-rs/commit/33467be768a682c6293fc2464adc3710a6a88a93))

### Performance Improvements

* cut captures and per-match replace cost ([6fd6d75](https://github.com/hyperi-io/grippo-rs/commit/6fd6d75b2f4aa725f0f1a678caecca442a578126))
* cut replace costs for patterns that can't match empty ([eb1b4d5](https://github.com/hyperi-io/grippo-rs/commit/eb1b4d504ae18a8cf8c77c8d5196fb4284971e39))
* find on the regex tier without the plan call ([0f7788f](https://github.com/hyperi-io/grippo-rs/commit/0f7788f0741e8172cd59d017b9ae79970d392c34))

## [0.2.4](https://github.com/hyperi-io/grippo-rs/compare/v0.2.3...v0.2.4) (2026-12-01)

### Bug Fixes

* add Elasticsearch-compatible parsing for convert ([a67d1c1](https://github.com/hyperi-io/grippo-rs/commit/a67d1c14e4e18427a906114d90af4fefb7f24e48))
* add optional IPV4 octet range checks to grok ([f8b87e8](https://github.com/hyperi-io/grippo-rs/commit/f8b87e80e2cff5c44de32a937bdfbb4d29b4902e))
* add str replacements without a UTF-8 pass ([2656c23](https://github.com/hyperi-io/grippo-rs/commit/2656c23b2d967af8aa3b2a5c6edd244245a9d00f))
* add strict ISO8601 and Java fraction readings ([f9b1bd2](https://github.com/hyperi-io/grippo-rs/commit/f9b1bd290de7e33fe742982111ce57495f3f706d))
* inline the convert calls and the replace wrappers ([8cc8478](https://github.com/hyperi-io/grippo-rs/commit/8cc84781a90aa9febf90a9cbb4874bc33c9f72f3))
* read an epoch of up to 18 digits without 128-bit maths ([8ba7919](https://github.com/hyperi-io/grippo-rs/commit/8ba7919146542f70699a1e2b32980055359b5fc8))
* reject invalid Java replacements ([60d5013](https://github.com/hyperi-io/grippo-rs/commit/60d501369055b1b8363773cdcd97ce38f3e92a25))

### Performance Improvements

* scrub a clean log line 2-3x faster ([ee706d6](https://github.com/hyperi-io/grippo-rs/commit/ee706d6054aa76e6163dd6e68b79e6b7ee7bbccf))

## [0.2.3](https://github.com/hyperi-io/grippo-rs/compare/v0.2.2...v0.2.3) (2026-12-01)

### Bug Fixes

* speed up Java $ on the backtracking tier and the field validators ([4b63370](https://github.com/hyperi-io/grippo-rs/commit/4b63370308a0a5cc76a2acefde1a8f1e577ad0f8))

## [0.2.2](https://github.com/hyperi-io/grippo-rs/compare/v0.2.1...v0.2.2) (2026-12-01)

### Bug Fixes

* leave systemd unit names out of the email rule ([7018fa0](https://github.com/hyperi-io/grippo-rs/commit/7018fa07b14c1e0d02b8eabf0727107493bbdab6))

## [0.2.1](https://github.com/hyperi-io/grippo-rs/compare/v0.2.0...v0.2.1) (2026-12-01)

### Bug Fixes

* borrow LiteralIndex rows for one path and value ([16dbc3e](https://github.com/hyperi-io/grippo-rs/commit/16dbc3ec14a4a0aa7c8b50a19403ee5e92fa28a4))
* let grippo-py return false from has() for absent parents ([1e31ef1](https://github.com/hyperi-io/grippo-rs/commit/1e31ef1dc310095e43f8a40899963cf8d28a387b))
* lex CEL as cel 0.14.5 does ([c925881](https://github.com/hyperi-io/grippo-rs/commit/c92588111be1287dd70df021d6f42c5243757dd9))
* match scalo's stream framing and split JSON arrays ([55dfc16](https://github.com/hyperi-io/grippo-rs/commit/55dfc1617a8656ef13de3198c73bced2e6da5196))
* read dissect reference keys ([8bc2dca](https://github.com/hyperi-io/grippo-rs/commit/8bc2dcaa0421e0486ff42ca2d5fee20f621dc3cb))
* report missing Cargo features in chain errors ([97df32f](https://github.com/hyperi-io/grippo-rs/commit/97df32fc52dd3c50fb4a823151ec28a0e8e410ad))

## [0.1.3](https://github.com/hyperi-io/grippo-rs/compare/v0.1.2...v0.1.3) (2026-11-30)

### Bug Fixes

* build without warnings when scrub or xml is off ([0f5ba89](https://github.com/hyperi-io/grippo-rs/commit/0f5ba892ed303bb658a4ae058da00786d6d8c234))
* lower size() and int() in CEL filters ([722dd62](https://github.com/hyperi-io/grippo-rs/commit/722dd622a6846f1564f982fef963d82759d41733))
* read a lone root key in CEL filters with one scan ([0a29533](https://github.com/hyperi-io/grippo-rs/commit/0a2953359493e32b1ec75603004c895e4c023dea))

## [0.1.2](https://github.com/hyperi-io/grippo-rs/compare/v0.1.1...v0.1.2) (2026-11-30)

### Bug Fixes

* escape nested scrub masks by parser format ([20df1f0](https://github.com/hyperi-io/grippo-rs/commit/20df1f009eb66a6d4c611cef9f721821bebdabeb))
* grippo 0.1.2, read CEL fields in one pass and skip missing root keys ([ea18e44](https://github.com/hyperi-io/grippo-rs/commit/ea18e44c48eec4ec8aad1f4bb4838bfae87180aa))
* quote dotted keys from record data ([a8bffe5](https://github.com/hyperi-io/grippo-rs/commit/a8bffe5c701ccf03ee261107c13ea8d2ed3abbc6))
* quote field keys to avoid ambiguous names ([5c8f870](https://github.com/hyperi-io/grippo-rs/commit/5c8f870b657e09da06707f3b26428ac26b23153b))
* read and scrub formats nested inside a record's fields ([a32a69f](https://github.com/hyperi-io/grippo-rs/commit/a32a69f69c66af44d4d341d67c5dc8fd3eb9081d))
* scrub XML elements using attribute values as field names ([caf5054](https://github.com/hyperi-io/grippo-rs/commit/caf505482670a55e2e905b6d3df86b82bbe71b79))

## [0.1.1](https://github.com/hyperi-io/grippo-rs/compare/v0.1.0...v0.1.1) (2026-11-30)

### Bug Fixes

* grippo 0.1.1, email masking and has() on an absent parent ([da01a41](https://github.com/hyperi-io/grippo-rs/commit/da01a41c26420b0b6b29b734c7f4b3a72f3f9e54))
* read and scrub XML documents as records ([01440e8](https://github.com/hyperi-io/grippo-rs/commit/01440e8fdf653a4c8c5d9d760111cd58a9f30f14))
* scrub any record type ([e273360](https://github.com/hyperi-io/grippo-rs/commit/e273360544bc8f52b5a1e203202d214cc0e5c93a))
