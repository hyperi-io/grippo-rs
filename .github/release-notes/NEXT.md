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
