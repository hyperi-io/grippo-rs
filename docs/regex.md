# Moving from the regex crate

`grippo::regex` has the [`regex`](https://docs.rs/regex) crate's API and gives its answers. Change the dependency and the import, and the rest of your code stays as it is, bar [the limits](#limits).

```sh
cargo add grippo --features regex
cargo remove regex
```

```rust
// use regex::Regex;
use grippo::regex::Regex;

fn main() -> Result<(), grippo::regex::Error> {
    let re = Regex::new(r"(?<key>\w+)=(?<value>\d+)")?;
    let caps = re.captures("disk=93").unwrap();
    assert_eq!(&caps["value"], "93");
    assert_eq!(re.replace_all("disk=93", "$value $key"), "93 disk");
    Ok(())
}
```

`grippo::regex::bytes`, `RegexSet`, `RegexBuilder`, `Replacer`, `escape` and the `regex!` macro are there under the same names.

## What you gain

A pattern that is a byte, a literal, a set of literals or a [chain of literals and class runs](strmatch.md#chains) runs with no regex engine. `error|warn|fatal`, `(?i)error`, `(\w+)=(\d+)` and `[^ ]+$` are such patterns. Every other pattern and every `RegexSet` runs on the engine the regex crate uses. `Regex::tier()` gives `Tier::Regex` for a pattern some text can send to the engine, which most chains are. One searched back from the end, such as `[^ ]+$`, is `Tier::Byte`, though a text with a character past ASCII can send it there too.

The engine still does three jobs for a pattern of that kind:

- It reads the groups of any pattern but a chain, on a match alone. Such a pattern with groups builds the engine as it compiles.
- It answers `shortest_match` on a chain, a set of literals or a literal without case. The first such call builds it.
- It takes over a chain's search at a character of three bytes or more, unless the run's class holds all of those as `.` and `[^"]` do, or when start after start fails. A search back from the end hands over at any character past ASCII when the class holds one. A chain builds the engine at the first search that needs it.

This is the median change in instructions against the regex crate for twelve patterns that need no engine, on texts of 0 to 256 bytes. `crates/grippo/examples/instr_regex.rs` holds the patterns and texts behind the tables on this page, built as a release:

| Call | A match [%] | No match [%] |
| --- | ---: | ---: |
| `is_match` | -36 | -34 |
| `find` | -45 | -39 |
| `find_iter` | -37 | -7 |
| `captures` | -26 | -10 |
| `captures_iter` | -32 | -54 |
| `split` | -33 | -35 |
| `replace_all` | -52 | -8 |
| `replace_all` with groups | -43 | -49 |

The six that aren't chains compile in 35% to 80% fewer instructions.

On the engine, `is_match` takes 4% to 5% fewer instructions. `replace_all` takes 11% fewer on a text that matches, and 5% fewer when the replacement has groups.

## What costs more

Each call first picks between the two kinds of search, and what it returns goes through memory once more. On a pattern the engine runs, that costs a fixed count of instructions, so it shows most on a short text with no match. These are the instructions added, as medians over three engine patterns on the same texts, with a dash where the call takes fewer:

| Call | A match | No match | Cause |
| --- | --- | --- | --- |
| `find` | +8 (2.0%) | +8 (2.1%) | The pick |
| `find_iter` | +22 (1.6%) | +25 (6.0%) | The pick, and an iterator that holds either kind |
| `split` | +17 (1.2%) | +20 (2.5%) | As `find_iter` |
| `captures` | +38 (5.9%) | +41 (7.8%) | The pick, and a larger result to move |
| `captures_iter` | +79 (3.5%) | +58 (9.1%) | As `captures`, for each match |
| `replace_all` | - | +16 (3.1%) | As `find_iter` |
| `replace_all` with groups | - | +34 (4.7%) | As `captures_iter` |

Six other cases cost more:

- A chain whose run meets a character of three bytes or more, such as a curly quote, pays for the walk and then the engine. `(\w+) (\w+)` over French prose takes up to 14% more in `find_iter`. The run of a class that holds all such characters, such as `.` or `[^"]`, reads past them, and only `is_match` takes more: 13% for `"(.*?)"` on a line with a curly quote and 22% on one with Chinese.
- A chain whose starts keep failing goes to the engine too. `([a-z]+)=([0-9]{3})` on `a=1a=1` repeated takes 45% more on 150 bytes and 12% more on 1,000. `[a-z]{50}a[0-9]` takes 82% and 22% more on the same lengths of `b` with an `a` every 17 bytes.
- `is_match` stops the engine at the first place a match is certain, and a chain walks to the match's end. `([a-z]+) ` takes 24 instructions more on a match, 8%, and `^(\d{4})-(\d\d)-(\d\d)` 17 more, 5%. On lines of German, French and Polish `\w+` takes about 75 more, 31% to 37%, and `(\w+) (\w+)` about 145 more, 45% to 55%.
- `find_iter` on a chain, a byte or a set of literals takes up to 19 instructions more on a text with no match, 4% at most.
- `captures` on a set of literals takes up to 20 instructions more on a match, 3.4%.
- Compiling a tiny pattern such as `x*` or `\bfoo\b` takes up to 2% more, because grippo reads the pattern before it picks. A chain takes less, as its engine waits for a text that needs it: `[a-z]+=[0-9]+` a quarter, `(\w+)=(\S+)` a sixtieth.

## Limits

- A function in another crate that takes a `regex::Regex` still needs one. `regex::Regex::new(re.as_str())` makes it, without any builder settings.
- `str::split(&re)` and the other calls through the nightly `Pattern` trait aren't there.
- `CaptureLocations`, `CaptureNames`, `SetMatches`, `SetMatchesIter` and `SetMatchesIntoIter` are one type each for both modules, so a trait can't be implemented for the text one and the bytes one apart.
- A `size_limit` under the default of 10 MiB puts the pattern on the engine, whose compiled size the limit is on. So does a pattern over 16 KiB, or a set of literals held to the end, such as `(?:foo|bar)$`.
- The Unicode tables and the standard library are always built in. The regex crate's `unicode-*`, `perf-*` and `std` features have no match here.

`scripts/regex_tests.py` runs the regex crate's test files on both crates and fails unless the results are the same. It leaves out `searcher.rs`, which tests the nightly trait.

See [`strmatch`](strmatch.md) for the API that reads Java, PCRE2, JavaScript and Python regexes too.
