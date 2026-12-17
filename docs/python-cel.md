# Python patterns and CEL filters

The reference for `StrMatcher`, `Program`, `ValueProgram` and `names` in the Python binding. The [binding README](../grippo-py/README.md) has the example.

`StrMatcher(pattern)` reads a regex as Rust's regex does. Without the `m` flag, `$` matches only at the very end, never before a final newline. Lookaround or a backreference doesn't build, and an empty pattern raises `ValueError`, since it would match everywhere. `is_match(text)` runs the cheapest check that gives the regex's answer, and `tier` names it: `Byte`, `Literal`, `LiteralSet` or `Regex`. `hint` says what would reach a faster one.

## Compiling and evaluating

- `Program.compile(text, *, allow_regex=False, root_presence=False, missing_parent_false=False, dotted_root_keys=False, fallback=False)` lowers a CEL filter to grippo's checks over raw JSON, with cel's meaning and no interpreter.
- A form outside what grippo lowers, such as a macro or a comparison of two fields, raises `Refusal`. `why` says what the form is, `span` where it sits, in `str` indices, and `error_class` is `refused`, `malformed` for text that isn't an expression, or `limit` for nesting too deep.
- `matches()` lowers only with `allow_regex=True`.
- `fallback=True` runs a form grippo doesn't lower on cel-rust 0.16.1 inside grippo, reading only the root fields it names, and `engine` says `"lowered"` or `"cel"`. A `Refusal` then means cel can't compile it either, or it calls `matches()` without `allow_regex`.
- `ValueProgram.compile` takes the same keywords, for an expression that gives a value. Its `eval` returns a `str`, `int` (a uint past 2**63 too), `float` (NaN and infinities too), `bool`, `None`, `list` or `dict`, and raises `ValueError` with the error's name.
- `eval(record)` takes the record as `bytes` or `str` and gives an `Outcome`. It's true only for a match, so an error reads as no match in an `if`, and `matches(record)` is `bool(eval(record))`.
- `Outcome.error` is `None` for true or false, else the name of the error cel would raise: `missing_root`, `missing_field`, `type_mismatch`, `malformed`, `overflow`, `conversion`, `out_of_range`, `duplicate_key`, `undeclared`, `function` or `other`.
- The rest of the names: `out_of_range` for a division by zero or an index past the end, `undeclared` for a function cel doesn't declare, `function` for a function's own failure, `duplicate_key` for a map with two keys that are one key, or `other` for the rest of cel's errors.

## Explaining, presence and names

- `explain()` names each check the filter runs, one line, for a startup log or a UI that shows what the runtime does.
- `has()` takes a member, `has(a.b)`, as cel does. `has(a)` on a bare name is rejected unless `root_presence=True`, which reads it as "the record has this root field".
- `missing_parent_false=True` reads `has(a.b)` as `False`, not `missing_root`, when `a` is absent.
- `dotted_root_keys=True` reads `a.b` as the root key `a.b` when the record has one, before the field `b` of `a`, as cel does. It costs up to 65% more a record on a filter that reads several paths, so it's off by default.
- `Program.reads()` and `ValueProgram.reads()` give each field path the expression reads, as a list of its keys, once each, in the order the text first reads them. `has(a.b)` reads `["a", "b"]`, and a computed index ends the path before it, so `a[x]` reads `["a"]` and `["x"]`. Keys stay apart because a key can hold a dot.
- `names(text)` gives a `Names` with `fields`, each path read once in the order first read as a string like `a.b` or `tags.k`, and `calls`, each a `Call` with `name`, `function` (what it resolves to, `optional.of` for `optional.of(1)`), `span` and `method`, in text order.
- Text cel parses is read from the fallback's tree, other text from its tokens, so a form `Program` refuses reads too. A variable a comprehension binds is no field: `names('tags.exists(t, t == "hot")').fields` is `["tags"]`.
- Text cel's lexer rejects, such as a vertical tab, a character outside a literal that isn't ASCII, or an unclosed string, raises `Refusal`, since neither engine compiles it.
