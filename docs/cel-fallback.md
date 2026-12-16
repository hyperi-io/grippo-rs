# The cel fallback

`expr` lowers part of CEL and refuses the rest. With the `expr-cel` feature and `Options::fallback` set to `Fallback::Cel`, grippo runs the refused text itself on cel-rust 0.16.1, the release `crates/grippo/src/sub/expr/expr/cel_interpreter_tests.rs` already holds the lowered forms to. A consumer then runs no CEL interpreter of its own, so `size()`, NaN ordering, `+` on a list and a map, and nesting limits come out the same wherever the filter runs.

```rust
use grippo::expr::{Engine, Fallback, Options, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut options = Options::default();
    options.fallback = Fallback::Cel;
    let p = Program::compile_with(r#"tags.exists(t, t == "hot")"#, &options)?;
    assert_eq!(p.engine(), Engine::Cel);
    assert!(p.matches(br#"{"tags":["hot","cold"]}"#));
    Ok(())
}
```

Only a refusal classed `Refused` falls back, so text cel rejects too stays the lowering's refusal. A `matches()` pattern the lowering can't build is `Refused`: cel builds it only on a branch it takes, so `true || a.matches("(")` is true, and a branch it takes fails as `EvalError::Function`, because cel gives only its message.

`Program`, `ValueProgram` and `ProgramSet` all take it. Text that lowers still runs lowered, and `engine()` says which ran. A cel program displays as `cel(<text>)`. The default, `Fallback::Refuse`, stays lowered only. `fallback` is a field in every build, so a config struct holding `Options` reads the same whatever the features. Without `expr-cel`, grippo doesn't depend on cel, and `Fallback::Cel` gives a `RefusalError` naming the missing feature for text that doesn't lower. In Python, `Program.compile`, `ValueProgram.compile` and `ProgramSet.compile` take `fallback=True`.

## What it binds

The lowering reads every field path the text reads, such as `a.b.c` or `tags`, and cel gets each one as a variable holding that path's value. Each `has()` of a field path is the lowered `has()`, handed over the same way. The reads go through the same `record::Record` the lowered path reads, raw JSON in one pass, so a raw line and a parser chain's fields work too. The paths come from cel's own parse tree, scoped the way cel scopes them, so a comprehension's variable is never looked up in the record.

- Numbers follow grippo's rule: an int when it fits `i64`, then a uint, then a double. Of two equal keys the first wins, as everywhere else in grippo.
- `root_presence`, `missing_parent_false` and `dotted_root_keys` mean the same on both engines, since the lowering does every read. Under `root_presence`, `has(name)` on a bare name runs on the fallback, though cel alone refuses it. `has()` of a comprehension's variable, or one where cel wants a name, as in `[1].exists(has(x), true)`, stays refused.
- Every free name is a field on both engines, so `type == "login"` reads the record's `type`, `MissingRoot` when there's none. The one exception is a type name cel registers compared with a `type()` call, as in `type(a) == string`, `type(a) in [int, uint]` or `type(d) == google.protobuf.Duration`, which is cel's type. A call of a function cel registers under a qualified name, such as `optional.of(1)`, keeps that name, whatever field shares it.
- `matches()` still needs `allow_regex`.
- `timestamp()`, `duration()` and their accessors run on grippo's own types, below.
- The two-variable comprehensions run, `m.all(k, v, v > 0)`, `exists`, `existsOne`, `transformList`, `transformMap` and `transformMapEntry`, each binding a key or index and a value.
- A backtick-quoted name, such as `` `request-id` `` or `` a.`b-c` ``, is a field wherever a plain name is one, `has()` included, on both engines. The fallback writes a quoted root name as a variable before cel parses the text, and parses one after a dot with cel's escape syntax on. Where a function, method or macro's variable goes, as in `` `size`(a) ``, both refuse it.
- Whitespace on both engines is cel's grammar's: space (0x20), tab (0x09), line feed (0x0A), carriage return (0x0D) and form feed (0x0C). A vertical tab (0x0B), or any character cel's grammar has no token for, is a `Malformed` refusal.

## Timestamps and durations

cel's chrono feature is off, so neither chrono nor chrono-tz is a dependency. `crates/grippo/src/sub/expr/expr/time.rs` gives cel both types, their functions, accessors and operators. A timestamp is seconds and nanoseconds over CEL's whole range, 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z, past jiff's last instant. jiff reads its calendar fields and zone offsets. Zone names resolve, case and all, in the tz database jiff-tzdb bundles (2026f), the same on every host.

The answers are cel 0.16.1's with chrono, held by a differential test over generated text and the corpus's timestamps, but in five places. The first two change the result of an expression that used cel's answer:

- An accessor with no zone reads UTC, as cel-spec has it. `timestamp('2026-01-01T23:30:00+05:00').getHours()` is 18, where cel read the offset written and gave 23. Pass the zone, `getHours('+05:00')`, to get 23.
- A duration's `getMilliseconds()` is its part below a second, as cel-spec has it. `duration('2s').getMilliseconds()` is 0, where cel gave 2000, and `duration('123.321456789s').getMilliseconds()` is 321, where cel gave 123321.
- A leap second, `23:59:60`, is a `Function` error, as in cel-spec. chrono read it.
- A named zone keeps its daylight saving rule past 2099, where chrono-tz's table ends in one offset.
- 25 zones' offsets differ from chrono-tz's 2025b database somewhere from year 1 to 2099. Most are rule changes since 2025b, such as Vancouver and Casablanca from 2026. The rest are corrected history before 1976, and `EST5EDT` and its three kin before 1967, which 2025b made links to a city. `time/tests.rs` lists each zone and its years.

Duration text reads as cel's own reader reads it, though cel-spec differs: `1h-30m` is 30 minutes, an exponent counts, and text after the last unit is ignored. All 94 timestamp and duration cases of cel-spec's conformance suite pass.

cel's chrono feature is in its default features. A crate that depends on cel 0.16 with them on turns chrono on in a consumer's whole build, since Cargo builds one cel. The fallback then refuses every text, naming that feature, rather than answer with cel's own timestamps. Turn off cel's default features in that crate.

## Errors

cel's errors map onto `EvalError` as the lowered path names the same failure. An undeclared root is `MissingRoot`. A missing key, or a field or string key read below a value that isn't a map, is `MissingField`. An operator or function on the wrong type is `TypeMismatch`, an int past its range `Overflow`, and `int()` of a string that isn't an int `Conversion`. A division by zero or an index past a list's end is `OutOfRange`, an undeclared function `Undeclared`, and any other function failure, such as a bad regex, `Function`. Any other cel error is `EvalError::Other`.

- Of two errors under `&&` or `||` the later one is the result, on both paths, since cel raises the right-hand one.
- A field that's absent or malformed is an error only where cel uses it, as lowered. On `{"g":2,"f":tru}`, `g == 2 || f == 1` and `g == 2 ? true : f == 1` are both true, and `f + 1 == 2` is `Malformed`.
- A list or object the record's reader takes and cel can't is `Malformed` wherever the fallback reads it: one holding a number past `f64`, a lone surrogate escape, or nesting past 128 levels. Lowered, a comparison with a literal, `size()` and a string method look only at its type and length, so `a != 1` on `{"a":[1e999]}` is true there.
- A filter whose value isn't a bool is `TypeMismatch`. A value expression gives a list or map as compact JSON with its keys sorted. A value JSON can't hold is an error: bytes are `TypeMismatch`, a NaN or infinity inside a list or map `OutOfRange`, and a map whose keys spell one JSON key, such as `1` and `"1"`, `DuplicateKey`, as is a map cel itself holds two equal keys in.

Text cel's parser rejects is a `Malformed` `RefusalError` with cel's messages as `why`, one a line, and its span the character cel's first error is at: `severity == && x` gives "Syntax error: ..." at bytes 12..13. That holds on the fallback, and with `expr-cel` built for text the lowering finds malformed. In Python the span is in `str` indices. `expr::check(text, &options)` gives every one of cel's errors as a `Diag` with a byte span, a line and a character column, and `Ok(Stats)`, cel's node count and deepest comprehension, where `compile_with` compiles.

## Parsing

cel has two parsers: ANTLR, which `Env::parser()` returns, and a Pratt parser behind cel's `parser_pratt` feature. The fallback reads each line with the Pratt parser where it gives ANTLR's tree, and with ANTLR otherwise:

- A lex error, `0X`, a raw bytes literal written `rb`, or a NUL byte goes to ANTLR, which refuses what the Pratt parser reads.
- So does text whose nesting and operators add up past 32, where the two parsers' limits on deep text differ.
- cel's Pratt parser expands only the standard macros and keeps no offsets. Text calling `optMap`, `optFlatMap`, `existsOne`, a `transform` macro or a three-argument `all`, `exists` or `exists_one`, a name in backticks, and `names()` go to ANTLR.
- Any Pratt error falls back to ANTLR, so a refusal's message and span are ANTLR's.

With `expr-cel-pratt` the Pratt parser has the environment's macros and offsets, so only the first two rules apply. It needs a cel with `Env::pratt_parser`: the workspace's `[patch.crates-io]` line, or the same line in yours.

A test holds the routed tree to ANTLR's on every CEL conformance line, and the starts of the selections and calls `names()` reads.

`instr_cel_parse` compiles the 2,609 lines once an iteration (build host, 11 Dec 2026):

| Build | Instructions | Against ANTLR |
| --- | --- | --- |
| ANTLR only | 516,655,125 | |
| default | 106,964,363 | -79.3% |
| `expr-cel-pratt` | 87,885,239 | -83.0% |
| `cel::Program::compile` | 493,361,304 | -4.5% |

## Cost

A lowered filter is unchanged. With `expr-cel` on, the expr arms of the instruction workloads moved by +0.61% (W2 `conditions`), +0.18% (W2 `all`), -0.18% (W3 `has`) and +0.06% (W4 `filters`) against main, inside the 2% gate ([benchmarks.md](benchmarks.md#whole-workloads-in-instructions), build host, 4 Dec 2026).

A fallback filter costs about a microsecond and up where a lowered one costs nanoseconds, so lower what you can. cel compiles a `matches()` regex on every record, which a lowered `field.matches("re")` or `matches(field, "re")` does once. `cargo bench --bench expr --features expr-cel -- expr_fallback` runs four filters `expr` refuses over the records the `expr` group uses. The `interp` arm models a consumer that runs an interpreter on every record: a fresh standard context a record, each root it names parsed and converted whole. Medians on the build host while it was shared with other builds, 4 Dec 2026, so read them to the nearest microsecond:

| Filter | small hit | small miss | large, late keys | interpreter a record |
| --- | --- | --- | --- | --- |
| `event.network.bytes < event.system.event_id` | 1.1 us | 1.3 us | 3.1 us | 46 to 55 us |
| `[event.dns.type, host].exists(t, t == "query")` | 2.6 us | 2.7 us | 5.0 us | 43 to 65 us |
| `event.network.bytes * 2 > 1000` | 0.8 us | 0.8 us | 2.6 us | 37 to 58 us |
| `event.dns.type == "query" ? event.network.bytes > 100 : host == "h2"` | 1.5 us | 1.8 us | 4.1 us | 45 to 53 us |

Binding each path's value, read in one pass, is 1.6 to 3.5 times faster on every cell than binding each root as a map of the keys the text selects, which took 2.3 to 8.6 us in back-to-back runs.

cel's parser and interpreter recurse. cel's parser takes up to 170 KiB of stack a bracket level in a debug build and under 11 KiB in a release one. A ternary's else arm opens an `expr` level with no bracket, so grippo counts each `?` whose else arm is still open as a level too. Where the thread has less stack left than the text's depth needs, grippo runs the parser on a stack of its own sized for that depth, so compiling holds on any thread in either build. With `expr-cel` built, compiling text the lowering finds malformed runs cel's parser too, to class the refusal, even under `Fallback::Refuse`, though a lowered program never runs it.

Running a fallback program recurses on the caller's thread. In a release build on x86_64, running the deepest text cel accepts, 95 levels, took up to 640 KiB of stack. A thread's 2 MiB default holds that. A Windows thread's 1 MiB is close, so run there on a thread with more.

cel's parser recurses a level a bracket before it counts its limit, so text it rejects could still overflow a thread. Text opening more than 96 brackets inside one another is a `Limit` refusal before cel runs. That's every bracket cel takes, since each opens an `expr` level, so no text cel compiles is refused. A list, map, call, macro or index 100,000 deep is refused on a 2 MiB thread in a test build.

The feature builds for `wasm32-wasip2`. A release binary that compiles one filter from its arguments and runs it on a record grows from 1,744,044 to 3,112,441 bytes with `expr-cel` on.

## Tests

With the feature on, every filter and value the tests against cel generate, 4,096 and 2,048 of them, also runs through the fallback and has to give the lowered answer, error kind included. 4,096 more add `has()` of a bare name and root keys holding a dot, under all eight mixes of `root_presence`, `missing_parent_false` and `dotted_root_keys`. The same mixes run filters on each corpus JSON file's own fields over up to 20 of its records, JSONTestSuite's malformed documents included, and the raw JSON fault tables run on both engines. A rules engine's classifier rules run under its options, and each of its `has()` rules joined by `&&` and `||` to each rule only cel runs.

2,048 more mix refused forms (two fields compared, macros, arithmetic, conversions, ternaries, list and map literals, indexes) with lowered leaves, and the fallback has to give cel's answer on a context holding every root field, over compact JSON, pretty JSON, lookups one path at a time and a parser's fields.
