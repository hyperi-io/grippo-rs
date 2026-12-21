# The cel fallback

`expr` [lowers](grok.md#what-lowers-to-native-steps) part of CEL and rejects the rest. With the `expr-cel` feature and `Options::fallback` set to `Fallback::Cel`, grippo runs the rejected text on cel-rust, the engine the lowered forms are tested against. A consumer then needs no CEL interpreter, so `size()`, NaN ordering, `+` on a list and a map, and nesting limits come out the same wherever the filter runs.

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

Only a refusal classed `Refused`, or a `Limit` for more field paths than a program holds, falls back. Text cel rejects too is refused. A syntax error carries cel's messages and span, and any other rejection carries grippo's reason. A `matches()` pattern the lowering can't build is `Refused`. cel builds it only on a branch it takes, so `true || a.matches("(")` is true. A branch it takes fails as `EvalError::Function`, because cel gives only its message.

`Program`, `ValueProgram` and `ProgramSet` all take it. Text that lowers still runs lowered. `engine()` on a `Program` or `ValueProgram` says which ran. A `ProgramSet` can mix engines, one filter lowered and the next on cel. A cel program displays as `cel(<text>)`. The default, `Fallback::Refuse`, stays lowered only.

`fallback` is a field in every build, so a config struct holding `Options` reads the same whatever the features. Without `expr-cel`, grippo doesn't depend on cel. `Fallback::Cel` then gives a `RefusalError` naming the missing feature for text outside the subset. Text with too many field paths keeps its `Limit` refusal. In Python, `Program.compile`, `ValueProgram.compile` and `ProgramSet.compile` take `fallback=True`.

## What it binds

The lowering reads every field path the text reads, such as `a.b.c` or `tags`, and cel gets each one as a variable holding that path's value. Each `has()` of a field path is the lowered `has()`, handed over the same way. The reads go through the same `record::Record` the lowered path reads, raw JSON in one pass, so a raw line and a parser chain's fields work too. The paths come from cel's own parse tree, scoped the way cel scopes them, so a comprehension's variable is never looked up in the record.

- Numbers follow grippo's rule: an int when it fits `i64`, then a uint, then a double. Of two equal keys the first wins, as everywhere else in grippo.
- `root_presence`, `missing_parent_false` and `dotted_root_keys` mean the same on both engines, since the lowering does every read. Under `root_presence`, `has(name)` on a bare name runs on the fallback, though cel alone rejects it. `has()` of a comprehension's variable stays rejected, and so does a `has()` where cel wants a name, as in `[1].exists(has(x), true)`.
- Every free name is a field on both engines, so `type == "login"` reads the record's `type`. It's `MissingRoot` when there's none.
- A type name cel registers, compared with a `type()` call, is cel's type. Examples are `type(a) == string`, `type(a) in [int, uint]` and `type(d) == google.protobuf.Duration`.
- A call of a function cel registers under a qualified name, such as `optional.of(1)`, keeps that name, whatever field shares it.
- `matches()` still needs `allow_regex`.
- `timestamp()`, `duration()` and their accessors run on grippo's types, as the next section says.

## Comprehensions, quoted names and whitespace

- The two-variable comprehensions run, `m.all(k, v, v > 0)`, `exists`, `existsOne`, `transformList`, `transformMap` and `transformMapEntry`, each binding a key or index and a value.
- A backtick-quoted name, such as `` `request-id` `` or `` a.`b-c` ``, is a field wherever a plain name is one, `has()` included, on both engines. The fallback writes a quoted root name as a variable before cel parses the text, and parses one after a dot with cel's escape syntax on. Where a function, method or macro's variable goes, as in `` `size`(a) ``, both engines refuse it. A quoted label of a message literal, as in `` pkg.Msg{`a-b`: 1} ``, is cel's field name and is no variable.
- Whitespace on both engines is cel's grammar's: space (0x20), tab (0x09), line feed (0x0A), carriage return (0x0D) and form feed (0x0C). A vertical tab (0x0B), or any character cel's grammar has no token for, is a `Malformed` refusal.

## Timestamps and durations

cel's chrono feature is off, so neither chrono nor chrono-tz is a dependency. grippo gives cel both types, their functions, accessors and operators. A timestamp is seconds and nanoseconds over CEL's whole range, 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z, which runs past jiff's last instant. jiff reads its calendar fields and zone offsets. Zone names resolve, case and all, in the tz database jiff-tzdb bundles, the same on every host.

The answers are cel's with chrono, checked by a differential test, but in these places. The first two change the result of an expression that used cel's answer:

- An accessor with no zone reads UTC, as cel-spec has it. `timestamp('2026-01-01T23:30:00+05:00').getHours()` is 18, where cel read the offset written and gave 23. Pass the zone, `getHours('+05:00')`, to get 23.
- A duration's `getMilliseconds()` is its part below a second, as cel-spec has it. `duration('2s').getMilliseconds()` is 0, where cel gave 2000. `duration('123.321456789s').getMilliseconds()` is 321, where cel gave 123321.
- A leap second, `23:59:60`, is a `Function` error, as in cel-spec. chrono read it.
- A named zone keeps its daylight saving rule past 2099, where chrono-tz's table ends in one offset.
- Some zones' offsets differ from chrono-tz's database, where the bundled tz database has newer rules or corrected history.

Duration text reads as cel's reader reads it, though cel-spec differs: `1h-30m` is 30 minutes, an exponent counts, and text after the last unit is ignored unless it starts a malformed number. Every timestamp and duration case of cel-spec's conformance suite passes.

cel's chrono feature is in its default features. A crate that depends on cel with them on turns chrono on in a consumer's whole build, since Cargo builds one cel. The fallback then rejects every text, naming that feature, rather than answer with cel's timestamps. Turn off cel's default features in that crate.

## Errors

cel's errors map onto `EvalError` as the lowered path names the same failure. An undeclared root is `MissingRoot`. A missing key, or a field or string key read below a value that isn't a map, is `MissingField`. An operator or function on the wrong type is `TypeMismatch`, an int past its range `Overflow`, and `int()`, `uint()` or `double()` of a string that doesn't parse `Conversion`. A division by zero or an index past a list's end is `OutOfRange`, an undeclared function `Undeclared`, and any other function failure, such as a bad regex, `Function`. Any other cel error is `EvalError::Other`.

- Of two errors under `&&` or `||` the later one is the result, on both paths, since cel raises the right-hand one.
- A field that's absent or malformed is an error only where cel uses it, as lowered. On `{"g":2,"f":tru}`, `g == 2 || f == 1` and `g == 2 ? true : f == 1` are both true, and `f + 1 == 2` is `Malformed`.
- A list or object the record's reader takes and cel can't is `Malformed` wherever the fallback reads it. That's one holding a number past `f64`, a lone surrogate escape, or nesting past 128 levels. Lowered, a comparison with a literal, `size()` and a string method look only at its type and length, so `a != 1` on `{"a":[1e999]}` is true there.
- A filter whose value isn't a bool is `TypeMismatch`.
- A value expression gives a list or map as compact JSON with its keys sorted. A value JSON can't hold is an error. Bytes are `TypeMismatch`, an optional is `Malformed`, and a NaN or infinity inside a list or map is `OutOfRange`. A map whose keys spell one JSON key, such as `1` and `"1"`, is `DuplicateKey`, as is a map cel holds two equal keys in.

Text cel's parser rejects is a `Malformed` `RefusalError`, or a `Limit` where cel reports its recursion limit. cel's messages are its `why`, one a line. Its span is the character cel's first error is at: `severity == && x` gives "Syntax error: ..." at bytes 12..13. That holds on the fallback, and with `expr-cel` built for text the lowering finds malformed. In Python the span is in `str` indices. `expr::check(text, &options)` gives every one of cel's errors as a `Diag` with a byte span, a line and a character column. Where `compile_with` compiles, it gives `Ok(Stats)`, cel's node count and deepest comprehension.

## Parsing

cel has two parsers: ANTLR, which `Env::parser()` returns, and a Pratt parser behind cel's `parser_pratt` feature. The fallback reads each line with the Pratt parser where it gives ANTLR's tree, and with ANTLR otherwise:

- A lex error, `0X`, a raw bytes literal written `rb`, or a NUL byte goes to ANTLR, which rejects what the Pratt parser reads.
- So does text whose nesting and operators add up past 32, where the two parsers' limits on deep text differ.
- cel's Pratt parser expands only the standard macros and keeps no offsets. Text calling `optMap`, `optFlatMap`, `existsOne`, a `transform` macro or a three-argument `all`, `exists` or `exists_one`, a name in backticks, and `names()` go to ANTLR.
- Any Pratt error falls back to ANTLR, so a refusal's message and span are ANTLR's.

With `expr-cel-pratt` the Pratt parser has the environment's macros and offsets, so only the first two rules apply. A Pratt error still falls back to ANTLR. It needs a cel with `Env::pratt_parser`: the workspace's `[patch.crates-io]` line, or the same line in yours.

## Cost

A lowered filter is unchanged by the feature. A fallback filter costs far more than a lowered one, so lower what you can. An interpreter that parses and converts each root whole for every record costs more again. cel compiles a `matches()` regex on every record, which a lowered `field.matches("re")` or `matches(field, "re")` does once.

cel's parser and interpreter recurse. The parser takes far more stack a bracket level in a debug build than in a release one. A ternary's else arm opens an `expr` level with no bracket, so grippo counts each `?` with its else arm still open as a level as well.

Where the thread has less stack left than the text's depth needs, grippo runs the parser on a stack sized for that depth, so compiling holds on any thread in either build. With `expr-cel` built, under `Fallback::Refuse`, a refusal of text the lowering stopped in runs cel's parser the first time its span, reason or class is read, so a compile that refuses pays nothing for it. A lowered program never runs it.

Running a fallback program recurses on the caller's thread. In a release build on x86_64, the deepest text cel accepts, 95 levels, fits a thread's 2 MiB default. A Windows thread's 1 MiB is close, so run there on a thread with more.

cel's parser recurses a level a bracket before it counts its limit, so text it rejects could still overflow a thread. Text opening more than 96 brackets inside one another is a `Limit` refusal before cel runs. That's every bracket cel takes, since each opens an `expr` level, so no text cel compiles is rejected.

cel builds its whole parse tree before it counts a chain's depth, about 1,600 bytes a byte on `a[0][1]...`. More than 96 operators of one kind chained on one another (`a.b.c`, `a[0][1]`, `a + b + c`) is a `Limit` refusal before cel runs. An optional select, `a.?b`, counts as a select, and the dots of a message's type, `a.b.c{}`, don't. 96 is the cel-rust fork's recursion limit, so no text cel takes is rejected. The reason is grippo's, `operators nested deeper than cel compiles`, in place of cel's `Recursion limit of 96 exceeded`.

The feature builds for `wasm32-wasip2`.

See [CEL filters in Python](python-cel.md) for the same filters from the Python binding.
