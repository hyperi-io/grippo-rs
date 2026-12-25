<!-- doc-age: history -->
> "the supreme goal of all theory is to make the irreducible basic elements as simple and as few as possible without having to surrender the adequate representation of a single datum of experience"
>
> Albert Einstein, "On the Method of Theoretical Physics", Herbert Spencer Lecture, Oxford, 10 June 1933

This release removes copied code, most of it in scrub, and mends the wrong answers that turned up on the way.

## Simpler

- Scrub's code is about 1,800 lines shorter. One reader takes every quoted value and one writer makes each mask.
- Epoch counts, closing quotes and backslash escapes each have one reader.
- The generated stock grok parsers are about 2,500 lines shorter.

## Faster

Each figure is instructions against 0.5.10, on the same input.

- Reading a JSON log record takes 12% to 44% fewer.
- Scrubbing a line of text takes 11% to 74% fewer.
- CSV takes 38% fewer and W3C logs 35%.
- A grok list takes up to 35% fewer on a line it matches. A grok pattern that starts with fixed text takes 29% to 49% fewer.
- A chain of character runs and literals that starts with `^`, such as `^([a-z]+)=([0-9]+)`, runs with no regex engine. Without the `^`, and for text between two markers, grippo tries the same way first and hands the engine only the lines that need it.
- A CEL filter stops reading a record once its answer is known. In Python it reads only the fields it names.

The speed tables rest on public logs, each pinned to its download so you can check them.

Two costs went up. A set of two or more regexes takes 1.3 to 2.1 times the instructions to build. Scrubbing a record with nothing to mask takes about 2% more.

## Fixed

- A credential under an empty one, as in a header dump with a blank `X-Api-Key:` above `Authorization:`, is masked.
- An address after a written `\u003c`, as Go writes `<` in JSON, is masked whole and the JSON stays valid.
- Scrubbing a deeply nested record takes time in step with its size.

## New

- `from grippo import re` stands in for Python's `re`.
- The `grippo::regex` feature gives the regex crate's API.
- Your own grok fields, CEL functions and personal data checks.
- Text helpers for white space, `${NAME}` references, letter cases and yes/no words.
- Version numbers: `%{SEMVER}` in grok and Kubernetes' `semver()` functions in CEL. They're in every Python wheel, and behind the `semver` feature in Rust.
- A score out of 10 on every primitive.
- In Python, `import grippo` warns on an x86_64 Linux CPU without AVX2, which the wheel can't run on.

## What you have to do

- **Build every pattern and plan you run.** Some that built before now fail, such as a possessive `a++a` under the Oniguruma dialect or a plan `fallback` on a hop that reads many values.
- **Run your logs through scrub and compare.** Some values are masked that weren't, and some are left that were masked.
- **Check inputs you expect to be read.** More broken XML, JSON and framing is rejected, and `ZoneNames` rejects offsets past 18 hours.
- **Java-style dates:** `N` is now nanoseconds since midnight, so write `n` for a fraction of a second.
- **Alerts on `grippo_strmatch_regex_fallback_total`:** it counts matchers on the regex engine alone.
- **Rust sinks:** pass `Fields::rollback` what `mark()` gave.

Every changed answer, with examples, is in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0511).
