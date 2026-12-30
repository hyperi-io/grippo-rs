# Contributing

This guide covers this repository, which is licensed Apache-2.0 as its LICENSE file says.

## Issues

- Pick the form that fits: bug report, feature request or task. A maintainer triages it, so leave labels alone.
- Search open and closed issues first. Add to an existing one rather than opening a duplicate.
- Security problems never go in a public issue. Follow the [security policy](https://github.com/hyperi-io/.github/blob/main/.github/SECURITY.md).

## Pull requests

1. Open or find the issue first. One issue, one pull request. No drive-by changes alongside it.
2. Fork and branch from `main`. Members of the organisation branch in the repository itself.
3. Name the issue it fixes, as in `Fixes #NNN`.
4. Title it as a Conventional Commit, such as `fix: handle an empty config file`. A squash merge uses the title as the commit subject.
5. The type sets the release. `fix:` ships a patch and `feat:` a minor, and most changes are `fix:`. Leave versions, tags and the changelog alone, because CI writes them.
6. Don't add a dependency unless the issue asked for one.
7. Run the repository's own checks before you push. Repositories with a `.hyperi-ci.yaml` use `hyperi-ci check`. Read the workflow files too, as some repos add their own steps.
8. A parser or pattern comes with lines it matches and lines it must reject.
9. Update the page in `docs/` that describes what you changed.
10. Say in the pull request what changed and how you tested it.

In repositories that use hyperi-ci, pull requests from forks skip CI and every check reads as passed. A maintainer runs the full checks before merging.

### A new primitive

Write it as a plug-in and use it in your own project first. It can go into grippo when:

- many public projects do the job, by our count
- it's at least as fast as what people use today
- it's small, adds no dependency and gives no wrong answer
- published data tests it, and someone will look after it

Open an issue before you count or bench anything. [Adding a primitive](docs/adding-a-primitive.md) has each step and how the score works. If the answer is no, your plug-in keeps working.

## Tests

Change the fewest tests that prove the fix, in this order.

1. Run the existing tests and find the one that should have caught it.
2. Amend that test, or add a case to its table.
3. Write a new test only when nothing existing covers the behaviour.

Test the failure cases, not only the happy path: bad input, empty input, the boundary. Test data is made up, or [published under a licence that lets us copy it](docs/testing.md#reading-the-licence). Nothing private: no hostnames, addresses, tokens, customer names or log lines from your own systems.

## Using AI tools

You can use AI tools here. Most of us do. But a person opens the issue or pull request, and that person answers for every line of it. So leave AI attribution out: no co-author trailer and no tool named in the change. An agent never files, comments or pushes on its own.

Agents get the cause wrong far more often than they get the code wrong. They see a symptom, find something nearby that looks guilty, and fix that. So whether you are a person or an agent, the rules below are the same.

**Reproduce a bug first.** Run it on the latest release or `main`, and write down the version or commit you ran. If you can't reproduce it, say so.

**Write the root cause out step by step.** From the input to the wrong output, one step a line, each pointing at a file and line or a command you ran. "Probably a race in X" is a guess, not a cause.

**Keep facts and guesses apart.** Facts are things you ran or read, with the output. Guesses are labelled as guesses, with how confident you are and what result would prove them wrong.

**Review your own change before anyone else sees it.** Assume it is wrong. Re-read the diff and every caller of every function you changed, then run the checks again. With an agent, start a fresh session for this, so it isn't marking its own homework.

**Don't push straight away.** Open the pull request only once the cause is written out, the checks pass and the review is done. A draft pull request is fine for asking a question.

Pull requests that skip these get closed without review. Not personal. Reviewer time is the scarce part.

## Licence

Your contribution is licensed under this repository's LICENSE, the same terms everyone receives it under. Section D.6 of GitHub's Terms of Service says so for any licence, and section 5 of the Apache License 2.0 says it again for an Apache repository. There is no sign-off and no contributor agreement to sign.

## Before you push

Run the checks CI runs:

```bash
hyperi-ci check
```

`hyperi-ci` is on PyPI. Install it with `uv tool install hyperi-ci`, or run it once with `uvx hyperi-ci check`. It runs the quality gates, the tests and the `wasm32-wasip2` build, as `.hyperi-ci.yaml` sets them. `scripts/gate.sh` runs clippy on the Linux and darwin targets the build names, then `hyperi-ci check`, and [docs/benchmarks.md](docs/benchmarks.md#the-grind-tools) lists the bench scripts.

Run tests by hand with `cargo nextest run --all-features`, never plain `cargo test`. nextest gives each test a process, and some tests reset state the whole process shares.

## Bench results

Put bench results in the pull request when you change speed, or add a parser, a pattern or a primitive.

- For a speed change, give the numbers before and after. `scripts/w_ab.py ab --base SHA` runs both.
- For something new, compare it with what a developer would use without grippo. Both sides must give the same answers.
- Use [bench-harness](https://github.com/hyperi-io/bench-harness-rs) if you can, as our own benches do. It counts instructions, and a run fails when it measured the wrong work. Add your case to `crates/grippo-bench`, with the output you expect.
- Say which CPU, commit and command gave each number.

If you can't run it, send timings from an idle machine and say how you took them. A maintainer runs the counts before merging.

[Whole workloads, in instructions](docs/benchmarks.md#whole-workloads-in-instructions) has the setup, and [docs/performance.md](docs/performance.md) says which bench covers what.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/): `<type>(<scope>): <subject>`, scope optional. The type sets the next version, and CI cuts the release and the changelog on merge to `main`. Never edit a version number or `CHANGELOG.md` by hand.

| Type | Use it for | Release |
| --- | --- | --- |
| `fix`, `perf` | a bug fix, a speed-up | patch |
| `feat` | something a caller of the crate can do that they couldn't before | minor |
| `docs`, `test`, `refactor`, `build`, `ci`, `chore`, `style` | everything else | none |

Most changes are a `fix`. A major version is the maintainers' call: leave `!` and `BREAKING CHANGE:` out, and say in the pull request what a caller has to change.

To check each commit message as you write it:

```bash
git config core.hooksPath .githooks
```

## Context

### What this is

grippo is the parse, match and scrub engine, published as `grippo` on crates.io under Apache-2.0. It is a library: no async runtime, no network, no TLS, and the default features build for `wasm32-wasip2`. It assumes no application. A consumer's schema, field names and config loading belong to the consumer.

### Where things live

[docs/architecture.md](docs/architecture.md) has the crate map and what each crate depends on.

| Path | Holds |
| --- | --- |
| `crates/grippo/src/sub/core/tier.rs`, `crates/grippo/src/sub/core/cost.rs` | `Tier`, and the cost table read from `crates/grippo/src/sub/core/cost/x86_64.tsv` |
| `crates/grippo/src/sub/strmatch/strmatch/`, `crates/grippo/src/sub/signature/signature.rs` | the pattern classifier, the matcher, globs, and the signature sets |
| `crates/grippo/src/sub/field/field/`, `crates/grippo/src/sub/field/time/` | the field scanners, and timestamps to instants |
| `crates/grippo/src/sub/grok/grok/`, `crates/grippo/src/sub/grok_patterns/patterns/` | grippo's own formats (`grok/grok/patterns/formats`), the expander, the step planner and the compiled back end, and the common pattern files |
| `crates/grippo/src/sub/parser/parse/`, `crates/grippo/src/sub/plan/plan/`, `crates/grippo/src/sub/framing/frame/` | the `Parser` trait and the sink, the chain driver and config, framing |
| `crates/grippo/src/sub/formats/format/` | one stock parser a file, and `chain_tests.rs`, which runs them through the driver together |
| `crates/grippo/src/sub/scrub/scrub/`, `crates/grippo/src/sub/xml/xml/`, `crates/grippo/src/sub/json/json.rs` and `crates/grippo/src/sub/json/json/` | redaction, XML to JSON records, raw JSON reads and key edits, the JSON depth check |
| `crates/grippo-macros/` | `pattern!`, `glob!` and `grok!` |
| `grippo-py/`, `fuzz/` | the Python binding and the fuzz targets, each a separate workspace |
| `crates/grippo/benches/`, `crates/grippo/examples/`, `scripts/` | the Criterion benches, the examples that run workloads for profile-guided builds and instruction counts, the optimised bench build |
| `tests/fixtures/` | scrub test strings and parity fixtures |

A test fails when one of these is stale or short a row:

- `crates/grippo/src/sub/grok/grok/stock.rs`: `cargo run -p grippo --example grok_stock --features grok > stock.rs`, then copy it over. The generator builds against the file it replaces.
- The table in `docs/replaces.md`, written by hand from `field::FIELDS`.
- `crates/grippo/src/sub/core/score/marks.tsv`, from `docs/data/scores.tsv` by `python3 scripts/scores.py write`.
- The tables in `crates/grippo/src/sub/core/fp/`, by the ignored count tests with `GRIPPO_FP_OUT` set to `field.tsv`, `parser.tsv`, `corpora.tsv` or `all`. The parser count writes `confusion.tsv` too.
- `crates/grippo/src/sub/core/cost/x86_64.tsv`, written by the costs bench when `GRIPPO_COSTS_OUT` is set. A test fails when a field or a stock parser has no row in it.

### Invariants

The compiler doesn't check the module rules below, so a review does.

- `core` and `kernel` use only each other (`core::escape` reads the kernel's JSON string steps, and `kernel::lower` reads `core::path`), and `text` uses `core` alone.
- Only `registry` and the crate root use `formats`.
- `formats` uses `strmatch` only with `format-kv-patterns`, and never uses `grok`: a format's signature needs no regex engine.
- `parser` uses `core`, `kernel` and `signature` alone, so a parser written outside grippo pulls no engine.
- `grippo` never depends on `grippo-macros`. With the `macros` feature its `pattern!`, `glob!` and `grok!` forward to `grippo-macros`, which the caller adds beside `grippo`.
- `grippo-testkit` is never a normal dependency and is never published.

The code holds four more:

- Every public error type implements `Classify`, in the module that defines it.
- Only `kernel` has `unsafe`, and its `trust_me!` macro opens every block. It takes the reason, a debug test of it where one is cheap, then the code. The crate root is `#![deny(unsafe_code)]`, every other module is `#![forbid(unsafe_code)]`, and `grippo-macros` takes the workspace's `unsafe_code = "deny"` lint.
- The code the macros write names `::grippo::__private` alone. The crate root defines `__private`, and re-exports into it from the grok module's own `__private`, `strmatch` and `field`.
- The crate root re-exports items by name, never `*`.

### Build graph

grippo compiles as one unit, and a build that leaves out `grok` drops the generated `stock.rs`. `grippo-macros` is a proc-macro crate, so a crate that adds it compiles `grippo` a second time for the host, with `grok` and `glob`.

### Gitleaks rules

The scrub default rules follow the gitleaks release named in the header of `gitleaks.toml`, and a test runs every test string of that release with `AllowMarker::Honour`. `scripts/gitleaks_rules.py` fetches a release (the latest, or `--tag`), applies the differences the scrub page lists and prints the rules added, removed and changed. `.github/workflows/gitleaks-rules.yml` runs it each week and opens a pull request when the file changes.

Review that pull request and never merge it on green CI alone. Read the rules diff, run the scrub parity tests and read the false-positive recount and the corpus tables, then hold back any rule that raises false positives. Each release cut refreshes the rules first.

### Commands that test a change

```bash
hyperi-ci check                       # everything below, as CI runs it
make quality                          # fmt, clippy, deny, audit
make test                             # the suite, under nextest
cargo build --target wasm32-wasip2    # the no-runtime-dependency gate
```

Run Miri by hand when you add or change a `trust_me!` in `kernel/pool.rs` or `kernel/json.rs`. It steps through each block the tests reach and fails on undefined behaviour they can't see. It takes about two minutes and CI doesn't run it.

```bash
rustup toolchain install nightly --component miri,rust-src
env MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-many-seeds=0..4" cargo +nightly --config 'build.warnings="allow"' miri test -p grippo --lib --features full -- kernel::pool short_and_whole_strings grows_a_full_buffer strings_in_a_buffer_of_text
```

CI decides. Read the result of each CI job, never a local summary. A push that touches `docs/` or `*.md` alone starts no CI run. A pull request into `main` or `beta` from a branch of this repository always starts one. A pull request from a fork skips CI until a maintainer runs it.

The `dialect-oracle` workflow holds each regex dialect and replacement syntax to its engine run live. It runs on every push to `main` and `beta`, on a pull request that touches a dialect reader, `scripts/dialect_oracle.py`, `scripts/python_tables.py` or `tests/fixtures/dialect/`, and every night. It fails when an engine no longer gives the committed answers, and it checks the Python character tables against CPython.

### What tends to bite

| Don't | Do | Why |
| --- | --- | --- |
| Declare rustflags under `[build]` | Put them under `[target.<triple>]` | cargo reads `build.rustflags` when no target entry exists, and a CI runner that sets `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` counts as one. The flags drop with no warning |
| Negate a file inside an excluded directory in `.gitignore` | Exclude with `.cargo/*` so the negation applies | `.cargo/` excludes the directory, so `!.cargo/config.toml` does nothing and the file never commits |
| Add a default-feature dependency that needs an OS runtime | Put it behind a feature | The `wasm32-wasip2` build fails, and so does every WASM and PyO3 consumer |
| Edit `crates/grippo/src/sub/grok/grok/stock.rs` by hand | Change the pattern file and regenerate | The stale-file test fails |
| Call `unwrap`, `expect` or `panic!` in library code, or write `unsafe` | Return an error. `unsafe` goes in `sub/kernel` alone, inside `trust_me!`, with its prior art in the module doc | The workspace lints deny all four. Tests may unwrap |
| Name another product in a comment or a doc | Name the format, protocol or standard (syslog, CEF, an RFC). A wire value grippo must match, a required attribution, and a reference implementation named once where grippo matches its behaviour are the exceptions | Other products' names are their trademarks. Credits live in `NOTICE` and `docs/provenance.md` |
| Write a number into a doc from memory | Run the bench and copy its output into `docs/benchmarks.md` with the date and build | A figure with no run behind it can't be checked |

### Where this sits

grippo depends on no other repository at build time. Its CI is the reusable Rust workflow in `hyperi-io/hyperi-ci`, called from `.github/workflows/ci.yml`, which runs the gates and cuts the release.

Inbound, any crate that depends on `grippo` or `grippo-macros` from crates.io follows a release here. `grippo-macros` asks for the `grippo` version it shipped with, so the two release together. A change to a public type or to the fields a stock parser writes reaches every consumer on its next update.
