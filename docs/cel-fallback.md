# The cel fallback

`expr` [lowers](expr.md#the-subset) part of CEL and rejects the rest. With the `expr-cel` feature and `Options::fallback` set to `Fallback::Cel`, grippo runs the rejected text on cel-rust, the engine the lowered forms are tested against. A consumer then needs no CEL interpreter, so `size()`, NaN ordering, `+` on a list and a map, and nesting limits come out the same wherever the filter runs.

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

Only a refusal classed `Refused`, or a `Limit` for more field paths than a program holds, falls back. Text neither engine compiles is a `RefusalError`. A syntax error carries cel's messages and span, and any other rejection carries grippo's reason. A `matches()` pattern the lowering can't build is `Refused`. With `allow_regex`, cel builds it only on a branch it takes, so `true || a.matches("(")` is true. A branch it takes fails as `EvalError::Function`, because cel gives only its message.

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
- `timestamp()`, `duration()` and their accessors run on grippo's types, as [timestamps and durations](#timestamps-and-durations) says.

## Your own functions

`Options::add_function` gives the programs compiled with those options a CEL function you wrote, and `Options::replace_function` puts yours in place of cel's. Other programs keep cel's.

```rust
use grippo::Value;
use grippo::expr::{CallError, Engine, Fallback, Options, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut options = Options::default().with_fallback(Fallback::Cel);
    options.add_function("internal", |args: &[Value<'_>]| match args {
        [Value::Str(host)] => Ok(Value::Bool(host.ends_with(".corp"))),
        _ => Err(CallError::Type),
    })?;
    let p = Program::compile_with("internal(host)", &options)?;
    assert_eq!(p.engine(), Engine::Cel);
    assert!(p.matches(br#"{"host":"db1.corp"}"#));
    Ok(())
}
```

Text that calls one runs only on cel, so `Fallback::Refuse` rejects it. Text that calls none still lowers. `f(x, y)` and `x.f(y)` both call it with `x` and `y`. `Program::custom_parts()` lists which of your functions a program calls and whether each replaced one of cel's. `replace_function` rejects a function such as `getFullYear`, as no `Value` holds a timestamp. An argument no `Value` holds, such as bytes, a duration or an optional, is `EvalError::TypeMismatch`.

A function is trusted code. It may be called more than once for a record, so it must have no side effects, and a panic in it reaches the caller. A list it returns has to hold a JSON array and a map a JSON object, or the call is a `Function` error.

A function of your own costs what the cel engine costs. As your function, a test of how a string ends takes about five times the instructions of the lowered `endsWith`, so write what CEL can say in CEL.

With the `check` feature on in your tests, `check::function("internal", internal, &examples).require()` holds your function to example calls, alone and in a filter. It then tries every other type, empty and 8 KB text and other argument counts. Each call has to be an error unless an example has the same argument types, and none may panic or change its answer.

If other projects would use your function too, [adding a primitive](adding-a-primitive.md) says whether it belongs in grippo.

## Comprehensions, quoted names and whitespace

- The two-variable comprehensions run, `m.all(k, v, v > 0)`, `exists`, `existsOne`, `transformList`, `transformMap` and `transformMapEntry`, each binding a key or index and a value.
- A backtick-quoted name, such as `` `request-id` `` or `` a.`b-c` ``, is a field wherever a plain name is one, `has()` included, on both engines. The fallback writes a quoted root name as a variable before cel parses the text, and parses one after a dot with cel's escape syntax on. Where a function, method or macro's variable goes, as in `` `size`(a) ``, both engines reject it. A quoted label of a message literal, as in `` pkg.Msg{`a-b`: 1} ``, is cel's field name and is no variable.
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

## Versions

With the `semver` feature, and in every Python wheel, the fallback has [Kubernetes' functions](https://kubernetes.io/docs/reference/using-api/cel/#kubernetes-semver-library) for semantic versions. As text `8.9.0` sorts after `8.15.0`, and as a version it sorts before:

```rust
use grippo::expr::{Fallback, Options, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::default().with_fallback(Fallback::Cel);
    let text = r#"semver(agent.version).isLessThan(semver("8.15.0"))"#;
    let old = Program::compile_with(text, &options)?;
    assert!(old.matches(br#"{"agent":{"version":"8.9.0"}}"#));
    Ok(())
}
```

| Call | Gives |
| --- | --- |
| `semver(text)` | A version, or a `Function` error where the text isn't one |
| `isSemver(text)` | Whether `semver(text)` gives one |
| `a.isLessThan(b)`, `a.isGreaterThan(b)` | A bool |
| `a.compareTo(b)` | -1, 0 or 1 |
| `a.major()`, `a.minor()`, `a.patch()` | An int |

- `semver(text)` rejects a leading `v`. `semver("v1.2.3", true)` takes it off, and reads `1.2` as `1.2.0` and `01.2.3` as `1.2.3`. `isSemver` takes the same second argument.
- `<` and `>` on two versions are a `TypeMismatch`, as Kubernetes has none. `==` ignores the build, so `1.2.3+a` equals `1.2.3+b`. A version never equals text: `semver(v) == '8.9.0'` is false and `!=` is true, so compare with `semver('8.9.0')`.
- A null or a number is a `TypeMismatch`, and a missing field is `MissingField` or `MissingRoot`, in `isSemver` too.
- A version can't be a value expression's result. Compare it or take a number from it.
- A number past `i64` is an `Overflow` from `major()`, `minor()` and `patch()`, where Kubernetes gives a negative one.
- With the feature on, `Options::add_function` finds these names taken. `replace_function` puts yours in for `semver` and `isSemver`, and rejects the methods, as no `Value` holds a version.

## Errors

cel's errors map onto `EvalError` as the lowered path names the same failure. An undeclared root is `MissingRoot`. A missing key, or a field or string key read below a value that isn't a map, is `MissingField`. An operator or function on the wrong type is `TypeMismatch`, an int past its range `Overflow`, and `int()`, `uint()` or `double()` of a string that doesn't parse `Conversion`. A division by zero or an index past a list's end is `OutOfRange`, an undeclared function `Undeclared`, and any other function failure, such as a bad regex, `Function`. Any other cel error is `EvalError::Other`.

- Of two errors under `&&` or `||` the later one is the result, on both paths, since cel raises the right-hand one.
- A field that's absent or malformed is an error only where cel uses it, as lowered. On `{"g":2,"f":tru}`, `g == 2 || f == 1` and `g == 2 ? true : f == 1` are both true, and `f + 1 == 2` is `Malformed`.
- A list or object the record's reader takes and cel can't is `Malformed` wherever the fallback reads it. That's one holding a number past `f64`, a lone surrogate escape, or nesting past 128 levels. Lowered, a comparison with a literal, `size()` and a string method look only at its type and length, so `a != 1` on `{"a":[1e999]}` is true there.
- A filter whose value isn't a bool is `TypeMismatch`.
- A value expression gives a list or map as compact JSON with its keys sorted. Lowered, it gives a field's own text, so a name written twice and a number's digits stay as the record has them. A value JSON can't hold is an error. Bytes are `TypeMismatch`, an optional is `Malformed`, and a NaN or infinity inside a list or map is `OutOfRange`. A map whose keys spell one JSON key, such as `1` and `"1"`, is `DuplicateKey`, as is a map cel holds two equal keys in.

Text cel's parser rejects is a `Malformed` `RefusalError`, or a `Limit` where cel reports its recursion limit. cel's messages are its `why`, one a line. Its span is the character cel's first error is at: `severity == && x` gives "Syntax error: ..." at bytes 12..13. That holds on the fallback, and with `expr-cel` built for text the lowering finds malformed. In Python the span is in `str` indices. `expr::check(text, &options)` gives every one of cel's errors as a `Diag` with a byte span, a line and a character column. Where `compile_with` compiles, it gives `Ok(Stats)`, cel's node count and deepest comprehension.

## Cost

A lowered filter is unchanged by the feature. A fallback filter costs far more than a lowered one, so lower what you can. An interpreter that parses and converts each root whole for every record costs more again. cel compiles a `matches()` regex on every record, which a lowered `field.matches("re")` or `matches(field, "re")` does once.

The stack the parser takes and the depth it accepts are in [the reference](expr-reference.md#stack-and-depth-limits).

The feature builds for `wasm32-wasip2`.

See [CEL filters in Python](python-cel.md) for the same filters from the Python binding.
