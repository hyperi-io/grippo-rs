# Adding a primitive

You wrote a `Field` or a CEL function for your own data, and you wonder if it belongs in grippo. It can if many projects do the job, it's at least as fast as what they use today, and it's small. If it can't, it stays your plug-in and nothing changes for you.

Every step works by hand. The folded `Agent` parts are for a coding agent.

## Use it yourself first

Run it as a plug-in in your own project, on your own data, until you trust it. [Your own fields](grok-reference.md#your-own-fields) and [your own functions](cel-fallback.md#your-own-functions) show how. That is the trial period, so grippo has no preview stage: a part that goes in is stable from its first release.

Check it from one of your own tests. [`check::field`](grok-reference.md#check-your-own-field) holds a field to its regex, on your lines and worse ones it makes from them. `check::function` tries a CEL function on your example calls. It can't know the right answers, so assert those yourself. Both sit behind the `check` feature, and `check::function` needs `expr-cel` too. From Python, [`grippo.check`](python.md) checks a grok definition, and a field's scan is written in Rust only.

Then open an issue with three lines: the job, who needs it, and who will look after it. Wait for a yes before you do the rest.

A grok definition or a list of rules moves into grippo as it is. A Rust `Field` does once it passes grippo's lints, so copy the `[workspace.lints.*]` tables from grippo's `Cargo.toml` into yours as `[lints.*]` before you write it. A Python function doesn't move: someone has to write it again in Rust.

<details><summary>Agent</summary>

- DO: `cargo add --dev grippo --features check` (`check,expr-cel` for a function), then call `check::field(&PART, &lines).require()` or `check::function("part", part, &examples).require()` from a `#[test]`. Give it one real line for each form the part reads.
- DO: search before you write. `grippo::field::FIELDS` lists the fields but `SEMVER`, `Library::default().names()` the grok names, and [scores.tsv](data/scores.tsv) every job.
- TRAP: a plug-in only its own tests call -> show the project that uses it, or say there is none
- CHECK: the test passes, and `Grok::custom_parts()` or `Program::custom_parts()` names the part
- DO: draft the issue and stop. Your person posts it.

</details>

## Count who needs it

Common is a count of public projects. We sampled 1,000 packages each from crates.io, PyPI and npm, and counted what those that match text do with it.

1. Find your job in [regex-jobs.tsv](data/regex-jobs.tsv). It has one row a language.
2. Add up `either` over the three rows, the projects that do the job.
3. Add up `matching` over the same rows, the projects that match any text.
4. Divide the first by the second, as a percentage: 131 of 1,193 is 11.0%.

People bring patterns and logs from other languages, so all three count, whichever one you call grippo from.

Don't use a row whose `status` is `not measured` or `unread`. If there's no row either, say so in your issue and we'll run the count. The survey sees regexes and well-known packages but not hand-written loops. If it misses many, list the projects you read and the line in each that does the job.

<details><summary>Agent</summary>

- DO: `awk -F'\t' '$2 == "IP address" {e += $9; m += $6} END {print e, m, 100 * e / m}' docs/data/regex-jobs.tsv`, with your job's name
- DO: for a job with no row, add its name to `JOBS` and its rule to `RULES` in `scripts/regex_jobs.py`, then run the script with `--unread F`. Read each drawn pattern, put `y` or `n` in `verdict` (an `unnamed` row takes the jobs it does or `none`), add the rows to `docs/data/regex-jobs-verdicts.tsv` and run the script without `--unread`. A rule right less than 80% of the time gives no mark.
- TRAP: counting a project because it imports the package -> open the call and read what it does
- DO: ask your person before the first run, because it downloads 3,000 packages

</details>

## Bench it

Set it against the fastest thing people use today: the standard library, the usual package or a regex. Use values from real data, the same ones for each side, and check that every side gives the same answers.

Divide the rival's instructions by yours. With several cases, take the geometric mean of the ratios: multiply them, then take the square root for two, the cube root for three and so on. If it runs from both Rust and Python, use the lower of the two.

For a field in your own crate, copy the worked bench, [part.rs](../crates/grippo/benches/common/part.rs) and [main.rs](../crates/grippo-bench/benches/part/main.rs). The second file's header says what else to add.

No instruction counter? Time it on an idle machine and say how. A maintainer takes the count that decides.

<details><summary>Agent</summary>

- DO: in a clone of grippo, copy `crates/grippo/examples/instr_fields.rs` to `instr_<job>.rs`, give it an `[[example]]` entry in `crates/grippo/Cargo.toml`, and name its arms `CASE-grippo` and `CASE-<rival>`, with no hyphen in the rival's name
- DO: `cargo build --release -p grippo --example instr_<job> --features <features>`, then `python3 scripts/scores.py bench target/release/examples/instr_<job>`. It needs Linux `perf` and prints cells for [scores.tsv](data/scores.tsv).
- DO: for Python, add the case to `grippo-py/benches/readers.py`
- TRAP: a rival built the slow way, such as a regex compiled on each call -> build it once, outside the loop
- CHECK: paste the commit, the CPU and the whole output into the pull request

</details>

## Score it

Three marks, each from 0 to 10:

- Common comes from the share of projects.
- Faster comes from the ratio.
- Small comes from the lines you add, leaving out blank lines, comments and tests. A list or table counts.

The overall is their average, to the nearest whole mark. With a mark not counted, the part waits until it is.

The bands are the lines `common`, `faster` and `small` at the top of [scores.tsv](data/scores.tsv). Common and faster get a point for each band your figure reaches. Small gets a point for each band at or above your line count.

```rust
use grippo::score::{FLOOR, PASS, Score};

// Made-up marks for common, faster and small.
let mine = Score::new(Some(6), Some(7), Some(8));
println!("{mine}, passes: {:?}", mine.passes());
let floors = [FLOOR.common, FLOOR.faster, FLOOR.small];
println!("floors: {floors:?}, pass mark: {PASS}");
```

`grippo::score::all()` lists each scored job your build does with its score, and so does Python's `grippo.score.all()`. The code above prints each mark's floor and the pass mark. The first row that fits is your answer:

| Your score | The answer |
| --- | --- |
| Any mark under its floor | It stays a plug-in |
| A mark nobody can count | It stays a plug-in until someone can |
| The overall under the pass mark | It stays a plug-in |
| A mark on its floor, or the overall on the pass mark | Near the line, so the project owner decides |
| Everything above that | It goes in, if nothing below stops it |

### What stops it whatever it scores

Any of these keeps it a plug-in:

- It gives a wrong answer, or takes text it shouldn't.
- It needs a new dependency.
- There's no published data to test it on.
- The format, or its list of valid values, changes from year to year.
- It slows down people who don't use it.
- Nobody will look after it.

We also take no part in an area that has had a confirmed wrong answer open for more than 30 days. While a leak or a crash is open, we take none at all.

<details><summary>Agent</summary>

- DO: add the job's row to `docs/data/scores.tsv`, fill `readers`, `survey`, `counted`, `projects`, `rust` and `python` from the steps before, and name the files in `source`. `python3 scripts/scores.py write` counts the lines and works out the marks.
- TRAP: moving code to another file to shrink the count -> name that file and its items in `source`
- TRAP: writing a mark in a comment, a doc or the pull request's title -> point at `grippo::score::of`
- CHECK: `python3 scripts/scores.py check` prints nothing
- DO: stop when the score is near the line or a mark can't be counted, and give your person the figures

</details>

## Test it on published data

Use at least two published sources with a licence that lets us copy them. A specification's own examples count as one. For anything secret, such as a key, make the values up: nobody needs a live one.

Bring four kinds of case:

- Matches, each with the exact end.
- The value inside longer text, at the start, the middle and the end.
- Lookalikes it must reject.
- Bad input: empty, cut short, not UTF-8 and very long.

If you change a part grippo already has, run the old and the new over the same data and list every answer that moved.

<details><summary>Agent</summary>

- READ: [adding a source](testing.md#adding-a-source) and [reading the licence](testing.md#reading-the-licence)
- TRAP: a value you made up and called real -> name the file, the line and the commit it came from
- TRAP: a made-up key written whole -> join its pieces when the test runs, or the push is blocked as a leak
- DO: stop when the licence is missing or unclear, and don't copy the file

</details>

## Get a second opinion

Ask someone who didn't write it to argue against it. Give them the code, the figures and this page. Put what they found, and what you changed, in the pull request. If you have nobody to ask, say so and we'll do it.

<details><summary>Agent</summary>

- DO: use a different model if you have one, or else a fresh session. Give it the code, the count, the bench output and the tests, but not your opinion of them. Send this word for word:

```text
Prove that this part should not go into grippo. Answer each question with a
file and line, a command you ran or a link. "Looks fine" is not an answer.

1. Read what the count rests on, its patterns or named projects. Do they
   do this job, or one that looks like it?
2. What would a developer use today? Is there a faster rival the bench left
   out, or one set up to be slow?
3. Do both sides of the bench give the same answers? Which real input would
   turn the result round?
4. What does the line count leave out: a shared helper, a generated table?
5. Find text it accepts and shouldn't. Then find text it misses.
6. Try it on empty text, text cut in half, text that isn't UTF-8 and a
   megabyte of near misses. Does it panic, loop or slow down?
7. Would two people expect different answers from the same text?
8. Who publishes the format, and how often has it changed?
9. What does someone who never uses it pay?
10. Can a grok pattern, a CEL expression or a part grippo already has do it?
11. Which mark is too high? Give the figure you would use and your evidence.
```

- DO: fix what it finds, score the part again if a mark moved, and paste its answers into the pull request

</details>

## Send it

Follow [CONTRIBUTING.md](../CONTRIBUTING.md). The pull request needs the count, the bench output, the tests and the second opinion. For a field, the code change is your file, its `mod` line and one line at the end of the `FIELDS` list. The tests then fail until it has a row in [replaces.md](replaces.md), [scores.tsv](data/scores.tsv), the false-positive tables and the cost table. You write the first two, `JUDGED` in `crates/grippo/src/sub/field/field/fp_tests.rs` and `SAMPLES` in `crates/grippo/benches/costs.rs`, and we rebuild the rest. For a CEL function, the issue settles where it goes. We rebuild the generated files and rerun the full data set and the bench.

**If it's a yes**, your part ships as stable. It stays through every patch release. You're its named owner, so its bugs come to you first.

If you go quiet, an issue asks for a new owner for six weeks. If nobody takes it, the part is marked for removal. It stays for one more minor release, and using it gives a warning.

**If it's a no**, we say which mark or rule failed. Your plug-in keeps working just as it did.

<details><summary>Agent</summary>

- DO: run the checks in [CONTRIBUTING.md](../CONTRIBUTING.md#before-you-push) and paste the last lines of the output
- TRAP: editing a generated file, such as `stock.rs`, by hand -> say it needs rebuilding
- DO: stop there. Your person opens the pull request and answers for it.

</details>

## What we don't take

We built or counted each of these, then left it out:

- Few projects read sizes such as 10MB, and they disagree: a bare `K` is 1,024 to some and 1,000 to others. Whichever we picked would be wrong for someone.
- Plenty of projects read version numbers, but in Rust the usual package was already faster, so the [`semver` feature](grok-reference.md#versions) uses that package. Most Python projects also need Python's own ordering, which is a different job.
- The count couldn't pick out money amounts reliably, so there's no mark for common.
