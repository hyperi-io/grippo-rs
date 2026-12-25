# CEL filter reference

What `size()` and `int()` give, how a record reads, what a refusal's class means, and how the [cel fallback](cel-fallback.md) parses. To write a filter, start with [CEL filters](expr.md).

## Presence, limits and refusal classes

Presence follows cel with two opt-ins:

- `has(_table)` on a bare name is rejected by default, as cel rejects it. With `Options::root_presence` set it's true when the record has that root field, which is an extension past cel.
- cel raises an error for `has(a.b)` when `a` is absent. With `Options::missing_parent_false` set it's false instead. A parent that isn't an object is `TypeMismatch` either way. On the fallback, a parent the text computes, such as `has([1][0].x)`, is `MissingField`.

A program reads at most `MAX_FIELDS` (16) field paths, prefixes included. More is a `Limit` refusal, which `Fallback::Cel` runs on cel.

A refusal's `class()` is one of three:

- `Limit` past the nesting limit, past the field paths a program holds, and for text of more than 100,000 code points.
- `Malformed` for text cel's parser rejects, such as `(a == 1` or `(true true)`, with the fallback on or off. Without the `expr-cel` feature, only text the lexer rejects or that ends where a token is needed is `Malformed`.
- `Refused` for any other refusal without the fallback, a `matches()` pattern the lowering can't build included.

## Names

`expr::names(text)` gives the field paths CEL text reads and each call with its byte span. It gives a `Malformed` refusal where the compilers' lexer rejects the text. A caller uses it to bind fields and allow calls.

- With `expr-cel`, text cel parses is read from the fallback's tree. A call's `function` is the name cel resolves, `optional.of` for `optional.of(1)`. Other text is read from its tokens.
- A method's receiver is a field (`msg.contains("x")` reads `msg`), and so is `.a`. A comprehension's variable isn't (`t` in `tags.exists(t, t == "x")`). Nothing in a literal or a comment counts.

## Syntax tree

With `expr-cel`, `expr::parse(text, &options)` gives the tree of a text as `Node`s that hold no cel type. It always reads with ANTLR. Use it to lower CEL to something else, such as SQL. `options.fallback` is ignored. A form the lowering rejects has a tree all the same, and a text `Program::compile_with` rejects with `Fallback::Cel` is rejected here the same way.

- A `Node` has a `kind` (`Ident`, `Select`, `Index`, `Call`, `Literal`, `List`, `Map`, `Struct`, `Unary`, `Binary`, `Ternary`, `Comprehension` or `Has`), a byte `span` of the text, and `children`. Every enum is `#[non_exhaustive]`.
- The tree is cel's after its macros expand. `xs.all(x, x > 0)` is one `Comprehension` with the range, the accumulator's start, the loop condition, the step and the result as children. The last four span the whole call. `!!a` and `--a` read as `a`, as cel's parser reads them.
- `Struct` is the one kind CEL has no other form for, `Type{field: v}`. Each field's name is a string `Literal` child, then its value, as a `Map`'s entries are.
- `Node::path_segments()` gives the keys of an ident or a chain of selects on one, and `path()` the same in grippo's path grammar. A backtick-quoted root is restored to the name as written, so ``a.`b.c` `` is `["a", "b.c"]` and `a["b.c"]`. A path is syntactic: a comprehension's variable reads as one too.
- `Node::walk()` visits each node before its children. `expr::check(text, &options)` weighs the same tree and lists every parse error cel made of a text it doesn't take.

`path::Path::to_steps()` lists a path's steps as `PathStep::Key` and `PathStep::Index`.

## Size and int

`size()` and `int()` give what cel gives. They read the field through the same one-pass read as every other leaf.

- `size()` of a string is its count of code points, as cel-spec has it. A field holding one two-byte character has size 1 and a letter with a combining accent has size 2. A list's size is its elements and a map's its distinct keys, which for a mounted XML or key=value document are the keys of its root. Any other type is `TypeMismatch`. Counting a map collects its keys, so it allocates.
- `int()` of a string reads it as Rust's `i64` parse does: an optional sign and digits, with no spaces and no fraction. Anything else is `Conversion`.
- `int()` of a double truncates toward zero when the double is strictly inside `i64`'s range. Otherwise it's `Overflow`, `-2^63` included. A uint past `i64::MAX` is `Overflow`. A bool, null, list or map is `TypeMismatch`.

`timestamp()` and `duration()` don't lower. The fallback runs them on grippo's own types over jiff, with no chrono ([differences](cel-fallback.md#timestamps-and-durations)).

## Raw JSON

`eval` and `eval_record` on a `record::Json` read raw JSON the same way, so they give the same answer on any bytes except a leading byte order mark, which `eval` skips and `record::Json::new` doesn't. A program reads every path it needs, and every root key `has()` asks about, together ([json.md](json.md)). `host == "h1" && event.dns.type == "query"` walks the record once. `matches` on a root `&&` or `||` stops that walk at the first term that settles the answer.

A program of one path reads it with one forward scan of the record. The scan descends into the objects the path runs through and passes over every other value. On x86_64 and aarch64 it checks each passed value to JSON's grammar. Elsewhere it reads them by their brackets and quotes. A path the scan can't settle as `record::Json::find` would is left to `find`. The lookup checks every value it passes, so a bad escape before a late key is `Malformed`.

Another `Record` is read one path at a time as leaves need them.

`Program::compile_in`, `ValueProgram::compile_in` and `ProgramSet::compile_in` add the paths they read to one `record::ReadsBuilder`. `eval_in` and `matching_in` take a [`record::Stage`](reads.md) of the set it builds. Every lowered consumer then shares each read from the record's root. A program cel runs reads the record as `eval_record` does. On raw JSON the first consumer reads the whole set in one pass with `Stage::fill`, and on any other record each path is read on its first use. A value below a field is still read by each consumer that asks for it. Under `dotted_root_keys`, a root key holding a dot that the record has clears only the reads it outranks.

## Malformed and partial records

- A root key whose quoted spelling, `"key"`, is nowhere in a record with no `\u` escape is `MissingRoot` with no read, even in a record broken in the middle. A record cut short is `Malformed` first. An empty key, or one holding `"`, `\`, `/` or a control character, is always read. `record::Json::find` keeps the same rule.
- A value read is checked in full. A value passed over is checked as the scan above does. A bad `\u` escape before the value read is `Malformed` on every target.
- A value is `Malformed` when the record isn't UTF-8 up to its end. A path that finds nothing is `Malformed` when the record isn't UTF-8 at all.
- Of two equal keys the first wins. A list or a map that a lowered `ValueProgram` returns is the record's text as written, repeated keys included, though grippo reads the first of them. `json::repeated_key` finds one.
- The byte entry points skip a byte order mark at the start. They are `eval`, `matches`, `matching`, `outcomes`, `first` and `ValueProgram::eval`.
- A record that opens as an object must have `}` as its last byte but white space, or it is `Malformed`. That check reads the two ends only.
  - It rejects a record cut short before a last `}`, and text after the record that doesn't end in one.
  - It passes a record cut short at an inner `}`, text that ends in `}`, two objects in a row and a trailing comma, and a read stops at the value it finds.
  - `Options::with_whole_record(true)` checks the whole record is one JSON value first, which rejects all of those. It costs more than a one-key read.

## Parsing

cel has two parsers: ANTLR, which `Env::parser()` returns, and a Pratt parser behind cel's `parser_pratt` feature. The fallback reads each line with the Pratt parser where it gives ANTLR's tree, and with ANTLR otherwise:

- A lex error, `0X`, a raw bytes literal written `rb`, or a NUL byte goes to ANTLR, which rejects what the Pratt parser reads.
- So does text whose nesting and operators add up past 32, where the two parsers' limits on deep text differ.
- cel's Pratt parser expands only the standard macros and keeps no offsets. Text calling `optMap`, `optFlatMap`, `existsOne`, a `transform` macro or a three-argument `all`, `exists` or `exists_one`, a name in backticks, and `names()` go to ANTLR.
- Any Pratt error falls back to ANTLR, so a refusal's message and span are ANTLR's.

With `expr-cel-pratt` the Pratt parser has the environment's macros and offsets, so only the first two rules apply. A Pratt error still falls back to ANTLR. It needs a cel with `Env::pratt_parser`: the workspace's `[patch.crates-io]` line, or the same line in yours.

## Stack and depth limits

cel's parser and interpreter recurse. The parser takes far more stack a bracket level in a debug build than in a release one. A ternary's else arm opens an `expr` level with no bracket, so grippo counts each `?` with its else arm still open as a level as well.

Where the thread has less stack left than the text's depth needs, grippo runs the parser on a stack sized for that depth, so compiling holds on any thread in either build. With `expr-cel` built, under `Fallback::Refuse`, a refusal of text the lowering stopped in runs cel's parser the first time its span, reason or class is read, so a compile that rejects pays nothing for it. A lowered program never runs it.

Running a fallback program recurses on the caller's thread. In a release build on x86_64, the deepest text cel accepts, 95 levels, fits a thread's 2 MiB default. A Windows thread's 1 MiB is close, so run there on a thread with more.

cel's parser recurses a level a bracket before it counts its limit, so text it rejects could still overflow a thread. Text opening more than 96 brackets inside one another is a `Limit` refusal before cel runs. That's every bracket cel takes, since each opens an `expr` level, so no text cel compiles is rejected.

cel builds its whole parse tree before it counts a chain's depth, about 1,600 bytes a byte on `a[0][1]...`. More than 96 operators of one kind chained on one another (`a.b.c`, `a[0][1]`, `a + b + c`) is a `Limit` refusal before cel runs. An optional select, `a.?b`, counts as a select, and the dots of a message's type, `a.b.c{}`, don't. 96 is the cel-rust fork's recursion limit, so no text cel takes is rejected. The reason is grippo's, `operators nested deeper than cel compiles`, in place of cel's `Recursion limit of 96 exceeded`.
