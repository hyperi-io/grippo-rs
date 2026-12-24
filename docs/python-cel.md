# Python patterns and CEL filters

The Python binding matches patterns with `StrMatcher` and filters records with `Program`, `ValueProgram` and `ProgramSet`, and reads [CEL](https://cel.dev) text with `names` and `grippo.expr`. The [README](../grippo-py/README.md) has a working example.

`StrMatcher(pattern)` reads a regex as Rust's regex does.

- Without the `m` flag, `$` matches only at the very end of the text, so a final newline stops it matching.
- Lookaround or a backreference doesn't build.
- An empty pattern raises `ValueError`, since it would match everywhere.

`is_match(text)` runs the cheapest check that gives the regex's answer. [`tier`](strmatch.md#tiers) names that check (`Byte`, `Literal`, `LiteralSet` or `Regex`) and `hint` says what would reach a faster one.

## Compiling and evaluating

- `Program.compile(text, *, allow_regex=False, root_presence=False, missing_parent_false=False, dotted_root_keys=False, fallback=False, whole_record=False)` [lowers](grok.md#what-lowers-to-native-steps) a CEL filter to grippo's checks over raw JSON. It has cel's meaning and no interpreter.
- A form grippo doesn't lower raises `Refusal`. A macro or a comparison of two fields is one. `why` says what the form is and `span` where it sits, in `str` indices. `error_class` is `refused`, `malformed` (the text isn't an expression) or `limit` (text past a size, nesting or field-path limit).
- `matches()` lowers only with `allow_regex=True`.
- `fallback=True` runs a form grippo doesn't lower on cel-rust inside grippo. It reads only the field paths the form names, and `engine` says `"lowered"` or `"cel"`. A `Refusal` then means cel can't compile the form either, it calls `matches()` without `allow_regex`, or it passes a limit.
- `ValueProgram.compile` takes the same keywords, for an expression that gives a value. Its `eval` returns a `str`, `int` (including a uint past 2**63), `float` (including a scalar NaN or infinity), `bool`, `None`, `list` or `dict`. It raises `ValueError` with the error's name.
- `eval(record)` gives an `Outcome`. It's true only for a match, so an error reads as no match in an `if`. `matches(record)` is `bool(eval(record))`.
- `ValueProgram.eval` and `ProgramSet.matching` take the same records as `eval`.

## Sets

`ProgramSet.compile(texts, ...)` lowers many filters together with the keywords `Program.compile` takes, so each field they read is found once a record. `matching(record)` gives the place of every filter true on the record, in order. A refused filter is never listed, and an error counts as false.

- `refused()` gives `(index, refusal)` for each text left out. With `fallback=True`, cel runs a text instead and only a text cel can't compile is listed.
- A text that needs a field path past the 64 a set holds, prefixes included, raises `Refusal`. Its `index` is the text's place.

## Records and errors

A record is `bytes`, `str` or a parsed `Mapping`. A filter looks up each field it names in a `Mapping` once, the way Python does, and never looks at a key it doesn't name. Each value reads as `PathSet.read_mapping` reads it.

- Keys are `str`. A value is a `str`, `bool`, `int`, `float`, `None`, list, tuple or `Mapping`. A value of any other type is an object with no members.
- An `int` past 64 bits is the number `read_path` gives for its digits.
- A `float` that isn't finite is written as the string `read_mapping` reads it as (`"nan"`, `"inf"` or `"-inf"`), since JSON has no number for it. An ordering of that field with a number errors, `==` with a number is false and `!=` is true. Every other field still reads.
- A `Mapping` stops at 64 levels. Raw `bytes` or `str` stops at 128, and deeper is `malformed`.
- A value read whole, as `size(a)` reads `a`, raises `TypeError` for a key that isn't a `str`. It raises `ValueError` past 64 levels or for an `int` with more digits than Python converts.
- With `whole_record=True`, or where cel runs a filter, the whole `Mapping` is written as JSON first. A field no filter reads is then checked too.

`Outcome.error` is `None` for true or false. Otherwise it names the error cel would raise:

- `missing_root`, `missing_field`, `type_mismatch`, `malformed`, `overflow` and `conversion`.
- `out_of_range` is a division by zero or an index past the end.
- `undeclared` is a function cel doesn't declare, and `function` is a function's own failure.
- `duplicate_key` is a map whose keys spell one JSON key, such as `1` and `"1"`, or hold two equal keys.
- `other` is the rest of cel's errors.

## Explaining, presence and names

- `explain()` gives one line naming each check the filter runs, or `cel(<text>)` where cel runs the filter. Use it for a startup log or a UI that shows what the runtime does.
- `has()` takes a member, `has(a.b)`, as cel does. `has(a)` on a bare name is rejected unless `root_presence=True`, which reads it as "the record has this root field".
- `missing_parent_false=True` reads `has(a.b)` as `False` when `a` is absent. Otherwise it's `missing_root`.
- `dotted_root_keys=True` reads `a.b` as the root key `a.b` when the record has one, before the field `b` of `a`, as cel does. It costs more a record on a filter that reads several paths, so it's off by default.
- `Program.reads()` and `ValueProgram.reads()` give each field path the expression reads. A path is a list of its keys, listed once in the order the text first reads it. `has(a.b)` reads `["a", "b"]`. A computed index ends the path before it, so `a[x]` reads `["a"]` and `["x"]`. Keys stay apart because a key can hold a dot.
- `names(text)` gives a `Names` with `fields` and `calls`. Each path in `fields` is a string such as `a.b` or `tags.k`, read once in the order first read. Each `Call` in `calls` has `name`, `function` (what it resolves to, `optional.of` for `optional.of(1)`), `span` and `method`, in text order.
- `names` reads text cel parses from the fallback's tree and other text from its tokens, so it reads a form `Program` rejects as well. A variable a comprehension binds is no field: `names('tags.exists(t, t == "hot")').fields` is `["tags"]`.
- Text cel's lexer rejects raises `Refusal`, since neither engine compiles it. A vertical tab, a character outside a literal that isn't ASCII and an unclosed string are examples.

## Syntax trees

- `grippo.expr.parse(text, *, allow_regex=False, dotted_root_keys=False)` gives the tree of a CEL text as frozen `Node`s, with no cel type in them. A form grippo doesn't lower has a tree all the same. A text `Program.compile(text, fallback=True)` rejects raises `Refusal` here as well. `parse` has no `root_presence`, so a bare `has(a)` is rejected.
- A `Node` has `kind` (`ident`, `select`, `index`, `call`, `literal`, `list`, `map`, `struct`, `unary`, `binary`, `ternary`, `comprehension` or `has`), `op`, `name`, `method`, `value`, `literal_type`, `path_segments`, `path`, `children` and `span`. `walk()` visits each node before its children.
- `name` is the ident, the selected field, the called function, the struct's type or the loop variable. A backtick-quoted name is its text without the backticks, and `span` includes them. For a two-variable comprehension `name` is the first variable.
- `span` is `(start, end)` in `str` indices. The nodes cel makes for a macro's expansion span the whole call.
- `path_segments` is the keys of an ident or a chain of selects on one, `("a", "b.c")` for ``a.`b.c` ``. `path` is the same in `PathSet`'s grammar, `a["b.c"]`. A path is syntactic: a comprehension's variable reads as one, and the caller decides what it binds.
- `xs.all(x, x > 0)` is one `comprehension`. Its children are the range, the accumulator's start, the loop condition, the step and the result.
- A `map`'s entries are children in key, value order. `Type{field: v}` is a `struct` with each field's name as a `string` literal child before its value.
- `grippo.expr.check(text, **keywords)` takes `Program.compile`'s keywords. It gives `Stats(nodes, max_comprehension_depth)` when `Program.compile` takes the text. Otherwise it raises `Refusal`, and `Refusal.diags` holds a `Diag(span, line, col, msg)` for each error cel made. For text cel parses that `Program.compile` still rejects, or text over 100,000 code points, it holds one `Diag` for grippo's refusal. `line` and `col` count from 1, and are 0 where `span` is `None`.

See [CEL filters](expr.md) for the subset these calls lower and how errors read.
