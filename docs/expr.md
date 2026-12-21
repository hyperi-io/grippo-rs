# CEL filters

[CEL](https://cel.dev) is an expression language for filters you keep in config, not code: `action == "denied" && port < 1024`.

A CEL filter runs as grippo checks over a record, with no CEL interpreter. The record is raw JSON, a raw text line or the fields a parser chain wrote ([record.md](record.md)). A string compare is a length check and a byte compare, `contains` is `memchr` or a prebuilt `memmem` finder, and a number compare reads the field's text once.

Filters live in `grippo::expr`. The cel fallback runs the forms the [lowering](grok.md#what-lowers-to-native-steps) doesn't take.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::expr` | `expr` | `crates/grippo/src/sub/expr/expr/` | `Program::compile` |
| [The cel fallback](cel-fallback.md) | `expr-cel` | `crates/grippo/src/sub/expr/expr/fallback.rs` | `Fallback::Cel` |

```rust
use grippo::expr::{Outcome, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"event.dns.type == "query" || event.dns.type == "answer""#)?;
    assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
    Ok(())
}
```

## Meaning

A filter gives the result cel gives when each root field of the record is a variable holding that field's JSON value. A number follows grippo's rule: an int when it fits `i64`, then a uint, then a double.

`eval` gives `Outcome::True`, `Outcome::False` or `Outcome::Error(kind)`. `matches` is true only on `True`. An error is what cel would raise, and what it means for a filter is the caller's call. These are the kinds:

| Error | Raised when |
| --- | --- |
| `MissingRoot` | the record has no such root field |
| `MissingField` | a key below a root is missing |
| `TypeMismatch` | a method or ordering is on the wrong type |
| `Malformed` | the JSON is malformed where a field was read |
| `Overflow` | `int()` is past `i64`'s range |
| `Conversion` | `int()` of a string that isn't an int |

- `&&` and `||` absorb errors as cel does: `false && error` is false and `true || error` is true. `!error` is an error. Of two errors the later one is the result, since cel raises the right-hand one.
- `==` and `!=` across unrelated types give false and true. An int and a double compare through `f64`, as cel does.
- A NaN, which a parser's float field can hold, is unequal to every number. `<`, `<=`, `>` and `>=` on it are false and raise no error.
- `startsWith`, `endsWith` and `contains` on a non-string are errors.
- grippo differs from cel on dotted names. cel reads `a.x` as the root variable `a.x` before the field `x` of `a`. grippo reads the field of `a` unless `Options::dotted_root_keys` is on, so a record keyed `"a.x"` is `MissingRoot` by default.

## The subset

These forms lower to native checks:

| Form | Example |
| --- | --- |
| Compare a field with a literal, either side | `event.system.event_id == 5158`, `3 < severity` |
| `in` over a list of literals | `t in ["query", "answer"]` |
| String methods with a string literal | `host.startsWith("prod-")`, `.endsWith`, `.contains` |
| `size()` or `int()` of a field, compared with a literal | `size(host) > 3`, `host.size() == 0`, `int(port) < 1024` |
| Presence of a member | `has(event.dns)` |

`&&`, `||`, `!`, parentheses, `true` and `false` combine them, as in `!(a == "x" && b == "y")`. `has(_table)` on a root field needs `Options::root_presence`.

Literals are cel's: escapes decoded, raw (`r"..."`) and triple-quoted strings, ints, uints (`7u`), doubles and hex. A field path is names joined by `.`, or `["key"]` for a key a name can't spell. `a["b.c"]` is one key.

`matches()` lowers only with `Program::compile_with(text, &Options::default().with_allow_regex(true))`, since a regex in a filter is a policy a caller opts into. `field.matches("re")` and `matches(field, "re")` both lower. They run on `strmatch`, which picks literal, prefix and class-run checks where the pattern allows and the regex engine where it doesn't. The search is unanchored, as cel's is. A pattern cel's string regex wouldn't compile is rejected.

## Refusals

Any other form is a `RefusalError` with the byte range of the first one. The caller then runs its own interpreter for that expression, or grippo runs it on cel ([the cel fallback](cel-fallback.md)). The refused forms are:

- arithmetic in a filter, ternaries and macros
- `size()` or `int()` anywhere but one side of a comparison
- other conversions such as `uint()`, and other function calls
- a `!` before a comparison, `in` or `size()`, since cel reads `!a == 1` as `(!a) == 1`
- a comparison of two fields
- bytes literals
- an ordering against `true` or `null`
- operators nested deeper than cel compiles (a `+` chain of more than 96 operators)

Presence follows cel with two opt-ins:

- `has(_table)` on a bare name is rejected by default, as cel rejects it. With `Options::root_presence` set it's true when the record has that root field, which is an extension past cel.
- cel raises an error for `has(a.b)` when `a` is absent. With `Options::missing_parent_false` set it's false instead. A parent that isn't an object is `TypeMismatch` either way.

A program reads at most `MAX_FIELDS` (16) field paths, prefixes included. More is a `Limit` refusal, which `Fallback::Cel` runs on cel.

A refusal's `class()` is one of three:

- `Limit` past the nesting limit, past the field paths a program holds, and for text of more than 100,000 code points. The fallback adds a limit of 1,296 variables for bare `has()` tests of a root and backtick-quoted root names.
- `Malformed` for text cel's parser rejects, such as `(a == 1` or `(true true)`, with the fallback on or off. Without the `expr-cel` feature, only text the lexer rejects or that ends where a token is needed is `Malformed`.
- `Refused` for any other refusal without the fallback, a `matches()` pattern the lowering can't build included.

## Names

`expr::names(text)` gives the field paths CEL text reads and each call with its byte span. It gives a `Malformed` refusal where the compilers' lexer rejects the text. A caller uses it to bind fields and allow calls.

- With `expr-cel`, text cel parses is read from the fallback's tree. A call's `function` is the name cel resolves, `optional.of` for `optional.of(1)`. Other text is read from its tokens.
- A method's receiver is a field (`msg.contains("x")` reads `msg`), and so is `.a`. A comprehension's variable isn't (`t` in `tags.exists(t, t == "x")`). Nothing in a literal or a comment counts.

## Syntax tree

With `expr-cel`, `expr::parse(text, &options)` gives the tree of a text as `Node`s that hold no cel type. It always reads with ANTLR. Use it to lower CEL to something else, such as SQL. `options.fallback` is ignored. A form the lowering refuses has a tree all the same, and a text `Program::compile_with` refuses with `Fallback::Cel` is refused here the same way.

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

## Values

`ValueProgram::compile` takes an expression that gives a value, for a computed column: `risk_score > 80 ? "high" : risk_score > 40 ? "medium" : "low"`, `bytes_in + bytes_out` or `value + "_enriched"`. A ternary's condition is any filter above and its arms are values. `+` joins fields and literals. `eval` gives a `grippo::Value` (null, bool, int, uint, float, string, or a list or object as JSON text) or the error cel would raise.

`+` follows cel. Each type adds only to the same type, so `1 + 1.5` is an error. An int or uint sum past its range is `EvalError::Overflow`. Strings and arrays concatenate. Anything else is a type mismatch, an array plus an object included.

## Sets

`ProgramSet::compile(&texts, &options)` lowers many filters over one table of field reads, for a routing table or a per-event rule list. `matching(json, &mut out)` writes the position of every filter true on the record, in order, so the caller decides which one wins. A field the set lowers is read once a record. A filter that runs on cel reads its own paths. Every filter that is exactly `field == "literal"` joins one hash lookup per field, so any number of such rows on two fields cost two lookups. Under `dotted_root_keys`, a second spelling of a path runs as an ordinary filter.

`first(json)` gives the position of the first filter true on the record, which is what `matching` lists first. Use it for a table where the first match wins. It stops once no filter left can give a lower position. That saves filter work and no field reads, since raw JSON has every field the set reads filled in the one pass `matching` makes, before the first filter runs. A record read a field at a time, such as a parser's fields, reads only the fields up to the match. `first_record` takes any `record::Record`.

`outcomes(json, &mut out)` gives each filter's `Outcome` by position, the one `Program::eval` gives for that text alone. Use it where the caller acts on `Outcome::Error`. A refused filter is `None`, for the caller to run itself. `outcomes_record` takes any `record::Record`.

With `Fallback::Refuse`, a text that doesn't lower is left out of the set and listed by `refused()` with its position, so the caller runs its interpreter for that one. With `Fallback::Cel` and `expr-cel` the set runs it on cel, and `refused()` lists the texts neither engine runs. The lowered filters of a set read at most `MAX_SET_FIELDS` (64) paths, prefixes included, so a filter can lower in a set that `Program::compile` rejects for more than `MAX_FIELDS`. A text that is otherwise accepted but takes the set past 64 fails the build with a `SetError` naming its `index`. A text refused for any other reason is listed by `refused()`, or runs on cel under `Fallback::Cel`.

## Input

`eval`, `matches`, `ProgramSet::matching`, `ProgramSet::outcomes`, `ProgramSet::first` and `ValueProgram::eval` take raw JSON bytes. `eval_record`, `matches_record`, `matching_record`, `outcomes_record`, `first_record` and `ValueProgram::eval_record` take any `record::Record` and give the same answer as the byte entry points on raw JSON with no byte order mark:

```rust
use grippo::expr::Program;
use grippo::record::Line;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"message.contains("denied")"#)?;
    assert!(p.matches_record(Line::new(b"login denied for bob")));
    Ok(())
}
```

A filter on a Windows command line misses `-Pass"word"` for `contains("-Password")`. Put `windows::normalized` values joined with a space in the field and filter on that ([masking credentials in a command line](windows.md#masking-credentials-in-a-command-line)).

- A raw line is the record `{"message": line}`, or another name through `Line::named`. `msg == "x"` on it is `MissingRoot` and `message.x == "y"` is `MissingField`, the errors cel raises on that record.
- `&Fields` after a chain such as `syslog > cef` reads each full name split at its dots, so `cef.src` is the field the chain wrote as `cef.src` and `cef` is an object. A filter there gives what it gives on the JSON record those fields stand for, errors included. A key holding a dot, `cef["a.b"]`, matches only a field name that quotes it so, as a parser writes it.
- A record read through `record::LayerPlan` reads each layer's paths from where the layer sits. After `ndjson > field("doc"):xml`, `doc.Event.ID` is an element of the document held in `doc`. The layer opens once a record, when a path first reaches it ([record.md](record.md#layers)).
- A value keeps the type its source gives it. A field a parser wrote as text, and anything from a text-only format such as syslog or XML, is a string. `cef.severity == "5"` is true and `cef.severity == 5` is false, as cel gives on a JSON string. A field with an `Int`, `Float` or `Bool` hint is that type.

## Raw JSON

`eval` and `eval_record` on a `record::Json` read raw JSON the same way, so they give the same answer on any bytes except a leading byte order mark, which `eval` skips and `record::Json::new` doesn't. A program reads every path it needs, and every root key `has()` asks about, together ([json.md](json.md)). `host == "h1" && event.dns.type == "query"` walks the record once.

A program of one path reads it with one forward scan of the record. The scan descends into the objects the path runs through and passes over every other value. On x86_64 and aarch64 it checks each passed value to JSON's grammar. Elsewhere it reads them by their brackets and quotes. A path the scan can't settle as `record::Json::find` would is left to `find`. The lookup checks every value it passes, so a bad escape before a late key is `Malformed`.

Another `Record` is read one path at a time as leaves need them.

`Program::compile_in`, `ValueProgram::compile_in` and `ProgramSet::compile_in` add the paths they read to one `record::ReadsBuilder`. `eval_in` and `matching_in` take a [`record::Stage`](reads.md) of the set it builds. Every lowered consumer then shares each read from the record's root. A program cel runs reads the record as `eval_record` does. On raw JSON the first consumer reads the whole set in one pass with `Stage::fill`, and on any other record each path is read on its first use. A value below a field is still read by each consumer that asks for it. Under `dotted_root_keys`, a root key holding a dot that the record has clears only the reads it outranks.

## Malformed and partial records

- A root key whose quoted spelling, `"key"`, is nowhere in a record with no `\u` escape is `MissingRoot` with no read, even in a record broken in the middle. A record cut short is `Malformed` first. An empty key, or one holding `"`, `\`, `/` or a control character, is always read. `record::Json::find` keeps the same rule.
- A value read is checked in full. A value passed over is checked as the scan above does. A bad `\u` escape before the value read is `Malformed` on every target.
- A value is `Malformed` when the record isn't UTF-8 up to its end. A path that finds nothing is `Malformed` when the record isn't UTF-8 at all.
- Of two equal keys the first wins.
- The byte entry points skip a byte order mark at the start. They are `eval`, `matches`, `matching`, `outcomes`, `first` and `ValueProgram::eval`.
- A record that opens as an object must have `}` as its last byte but white space, or it is `Malformed`. That check reads the two ends only.
  - It refuses a record cut short before a last `}`, and text after the record that doesn't end in one.
  - It passes a record cut short at an inner `}`, text that ends in `}`, two objects in a row and a trailing comma, and a read stops at the value it finds.
  - `Options::with_whole_record(true)` checks the whole record is one JSON value first, which refuses all of those. It costs more than a one-key read.

## Threads and display

`Program` is `Send + Sync`.

`Program` displays as one line naming each leaf's check, for a startup log. A program that runs on cel displays as `cel(<text>)`, keeping the text's line breaks:

```text
or(not(and(Eq(a.b, Str("x")), memmem(c, "yz"))), prefix(d, "q"))
```

See [the cel fallback](cel-fallback.md) for how grippo runs the forms this page rejects.
