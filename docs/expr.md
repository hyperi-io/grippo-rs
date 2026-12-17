# CEL filters

CEL filter expressions run as grippo checks over a record, with no CEL interpreter. The record is raw JSON, a raw text line, or the fields a parser chain wrote ([record.md](record.md)). A string compare is a length check and a byte compare, `contains` is `memchr` or a prebuilt `memmem` finder, and a number compare reads the field's text once.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::expr` | `expr` | `crates/grippo/src/sub/expr/expr/` | `Program::compile` |
| The cel fallback ([cel-fallback.md](cel-fallback.md)) | `expr-cel` | `crates/grippo/src/sub/expr/expr/fallback.rs` | `Fallback::Cel` |

```rust
use grippo::expr::{Outcome, Program};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"event.dns.type == "query" || event.dns.type == "answer""#)?;
    assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
    Ok(())
}
```

## Meaning

The result is the one cel 0.16.1 gives when each root field of the record is a variable holding that field's JSON value. A number is grippo's rule: an int when it fits `i64`, then a uint, then a double.

- `eval` gives `Outcome::True`, `Outcome::False` or `Outcome::Error(kind)`. `matches` is true only on `True`.
- An error is what cel would raise: a missing root (`MissingRoot`), a missing key below it (`MissingField`), a method or ordering on the wrong type (`TypeMismatch`), malformed JSON where a field was read (`Malformed`), `int()` past `i64`'s range (`Overflow`), or `int()` of a string that isn't an int (`Conversion`). What an error means for a filter is the caller's call.
- `&&` and `||` absorb errors as cel does: `false && error` is false, `true || error` is true. `!error` is an error. Of two errors the later one is the result, since cel raises the right-hand one.
- `==` and `!=` across unrelated types are false and true. An int and a double compare through `f64`, as cel does.
- A NaN, which a parser's float field can hold, is unequal to every number and `<`, `<=`, `>` and `>=` on it are false, not errors.
- `startsWith`, `endsWith` and `contains` on a non-string are errors.
- Not followed: cel reads `a.x` as the root variable `a.x` before the field `x` of `a`. grippo reads the field of `a` only unless `Options::dotted_root_keys` is on, so a record keyed `"a.x"` is `MissingRoot` by default.

## The subset

| Form | Example |
| --- | --- |
| Compare a field with a literal, either side | `event.system.event_id == 5158`, `3 < severity` |
| `in` over a list of literals | `t in ["query", "answer"]` |
| String methods with a string literal | `host.startsWith("prod-")`, `.endsWith`, `.contains` |
| `size()` or `int()` of a field, compared with a literal | `size(host) > 3`, `host.size() == 0`, `int(port) < 1024` |
| Presence of a member | `has(event.dns)`, and `has(_table)` for a root field with `Options::root_presence` |
| `&&`, `\|\|`, `!`, parentheses, `true`, `false` | `!(a == "x" && b == "y")` |

Literals are cel's: escapes decoded, raw (`r"..."`) and triple-quoted strings, ints, uints (`7u`), doubles and hex. Field paths are names joined by `.`, or `["key"]` for a key a name can't spell. `a["b.c"]` is one key, not two.

`matches()` lowers only with `Program::compile_with(text, &Options::default().with_allow_regex(true))`, since a regex in a filter is a policy a caller opts into. `field.matches("re")` and `matches(field, "re")` both lower. It runs on strmatch, which picks literal, prefix and class-run checks where the pattern allows and the regex engine where it doesn't. The search is unanchored, as cel's is, and a pattern cel's string regex wouldn't compile is rejected.

Anything else is a `RefusalError` with the byte range of the first form outside the subset, so the caller runs its interpreter for that expression, or grippo runs it on cel ([cel-fallback.md](cel-fallback.md)): arithmetic in a filter, ternaries, macros, `size()` or `int()` anywhere but one side of a comparison, other conversions such as `uint()`, other function calls, a `!` before a comparison, `in` or `size()`, as cel reads `!a == 1` as `(!a) == 1`, comparing two fields, bytes literals, an ordering against `true` or `null`, and operators nested deeper than cel compiles (a `+` chain of more than 96 operators). `has(_table)` on a bare name is rejected by default, as cel rejects it. With `Options::root_presence` set it's true when the record has that root field, an extension past cel. cel raises an error for `has(a.b)` when `a` is absent. With `Options::missing_parent_false` set it's false instead. A parent that isn't an object is `TypeMismatch` either way. A program reads at most `MAX_FIELDS` (16) field paths, prefixes included.

A refusal's `class()` is `Limit` past the nesting limit or the field paths a program holds, and `Malformed` for text cel's parser rejects, such as `(a == 1` or `(true true)`, with the fallback on or off. Without the `expr-cel` feature only text the lexer rejects or that ends where a token is needed is `Malformed`. Any other refusal is `Refused` without the fallback, a `matches()` pattern the lowering can't build included.

`expr::names(text)` gives the field paths CEL text reads and each call with its byte span, or a `Malformed` refusal where the compilers' lexer rejects the text. A caller uses it to bind fields and allow calls. With `expr-cel`, text cel parses is read from the fallback's tree, and a call's `function` is the name cel resolves, `optional.of` for `optional.of(1)`. Other text is read from its tokens. A method's receiver is a field (`msg.contains("x")` reads `msg`), so is `.a`, a comprehension's variable isn't (`t` in `tags.exists(t, t == "x")`), and nothing in a literal or a comment counts.

## Syntax tree

With `expr-cel`, `expr::parse(text, &options)` gives the tree of a text as `Node`s that hold no cel type, for a caller that lowers CEL to something else, such as SQL. `options.fallback` is ignored: a form the lowering refuses has a tree all the same, and a text `Program::compile_with` refuses with `Fallback::Cel` is refused here the same way.

- A `Node` has a `kind` (`Ident`, `Select`, `Index`, `Call`, `Literal`, `List`, `Map`, `Struct`, `Unary`, `Binary`, `Ternary`, `Comprehension` or `Has`), a byte `span` of the text, and `children`. Every enum is `#[non_exhaustive]`.
- The tree is cel's after its macros expand: `xs.all(x, x > 0)` is one `Comprehension` with the range, the accumulator's start, the loop condition, the step and the result as children, the last four spanning the whole call. `!!a` and `--a` read as `a`, as cel's parser reads them.
- `Struct` is the one kind CEL has no other form for, `Type{field: v}`. Each field's name is a string `Literal` child, then its value, as a `Map`'s entries are.
- `Node::path_segments()` gives the keys of an ident or a chain of selects on one, and `path()` the same in grippo's path grammar. A backtick-quoted root is restored to the name as written, so ``a.`b.c` `` is `["a", "b.c"]` and `a["b.c"]`. A path is syntactic: a comprehension's variable reads as one too.
- `Node::walk()` visits each node before its children. `expr::check(text, &options)` weighs the same tree and lists every parse error cel made of a text it doesn't take.

`path::Path::to_steps()` lists a path's steps as `PathStep::Key` and `PathStep::Index`.

## Size and int

`size()` and `int()` give what cel 0.16.1 gives. They read the field through the same one-pass read as every other leaf.

- `size()` of a string is its count of code points, as the CEL spec has it, so a field holding one two-byte character has size 1 and a letter with a combining accent has size 2. A list's size is its elements, a map's its distinct keys. Any other type is `TypeMismatch`.
- `int()` of a string reads it as Rust's `i64` parse does: an optional sign and digits, no spaces, no fraction. Anything else is `Conversion`. A double truncates toward zero when it's strictly inside `i64`'s range, and is `Overflow` otherwise, `-2^63` included. A uint past `i64::MAX` is `Overflow`. A bool, null, list or map is `TypeMismatch`.

Counting a map collects its keys, so it allocates.

`timestamp()` and `duration()` don't lower. The fallback runs them on grippo's own types over jiff, with no chrono ([differences](cel-fallback.md#timestamps-and-durations)).

## Values

`ValueProgram::compile` takes an expression that gives a value, for a computed column: `risk_score > 80 ? "high" : risk_score > 40 ? "medium" : "low"`, `bytes_in + bytes_out`, `value + "_enriched"`. A ternary's condition is any filter above, its arms are values, and `+` joins fields and literals. `eval` gives a `grippo::Value` (null, bool, int, uint, float, string, or a list or object as JSON text) or the error cel would raise.

`+` follows cel 0.16.1: each type adds only to the same type, so `1 + 1.5` is an error. An int or uint sum past its range is `EvalError::Overflow`, strings and arrays concatenate, and anything else is a type mismatch, an array plus an object included.

## Sets

`ProgramSet::compile(&texts, &options)` lowers many filters over one table of field reads, for a routing table or a per-event rule list. `matching(json, &mut out)` writes the position of every filter true on the record, in order, so the caller decides which one wins. A field the set reads is read once a record. Every filter that is exactly `field == "literal"` joins one hash lookup per field, so 986 such rows on two fields cost two lookups.

`first(json)` gives the position of the first filter true on the record, which is what `matching` lists first, for a table where the first match wins. It asks each field's lookup and each other filter in order of the lowest position it can give, and stops once nothing left can give a lower one. Stopping early saves filter work, not field reads: raw JSON has every field the set reads filled in the one pass `matching` makes, before the first filter runs, since reading each field alone searches the whole record for every field that's missing. A record read a field at a time, such as a parser's fields, reads only the fields up to the match. `first_record` takes any `record::Record`.

`outcomes(json, &mut out)` gives each filter's `Outcome` by position, the one `Program::eval` gives for that text alone, for a caller that acts on `Outcome::Error`. A refused filter is `None`, for the caller to run itself. `outcomes_record` takes any `record::Record`.

A text that doesn't lower is left out of the set and listed by `refused()`, with its position, so the caller runs its interpreter for that one. A set reads at most `MAX_SET_FIELDS` (64) paths. The text that needs one more fails the build with a `SetError` naming its `index`, unless it's refused for something else on its own, and then it's listed as it would be in an empty set. Any other refusal is listed.

## Input

`eval`, `matches`, `ProgramSet::matching`, `ProgramSet::outcomes` and `ValueProgram::eval` take raw JSON bytes. `eval_record`, `matches_record`, `matching_record`, `outcomes_record` and `ValueProgram::eval_record` take any `record::Record`, and give the same answer on raw JSON:

```rust
use grippo::expr::Program;
use grippo::record::Line;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p = Program::compile(r#"message.contains("denied")"#)?;
    assert!(p.matches_record(Line::new(b"login denied for bob")));
    Ok(())
}
```

A filter on a Windows command line misses `-Pass"word"` for `contains("-Password")`. Put `windows::normalized` values joined with a space in the field and filter on that ([windows.md](windows.md#masking-credentials-in-a-command-line)).

- A raw line is the record `{"message": line}`, or another name through `Line::named`. `msg == "x"` on it is `MissingRoot` and `message.x == "y"` is `MissingField`, the errors cel raises on that record.
- `&Fields` after a chain such as `syslog > cef` reads each full name split at its dots, so `cef.src` is the field the chain wrote as `cef.src`, and `cef` is an object. A filter there gives what it gives on the JSON record those fields stand for, errors included. A key holding a dot, `cef["a.b"]`, never matches a name.
- A record read through `record::LayerPlan` reads each layer's paths from where the layer sits: after `ndjson > field("doc"):xml`, `doc.Event.ID` is an element of the document held in `doc`. The layer opens once a record, when a path first reaches it ([record.md](record.md#layers)).
- A value keeps the type its source gives it. A field a parser wrote as text, and anything from a text-only format such as syslog or XML, is a string: `cef.severity == "5"` is true and `cef.severity == 5` is false, as cel gives on a JSON string. A field with an `Int`, `Float` or `Bool` hint is that type.

## Raw JSON

`eval` and `eval_record` on a `record::Json` read raw JSON the same way, so they give the same answer on any bytes. Every path a program reads, and every root key `has()` asks about, is one `json::Paths` set ([json.md](json.md)), walked once a record until it has them all. `host == "h1" && event.dns.type == "query"` walks the record once, not once per root. A program of one path takes one `record::Json::find`, which costs less than the walk on a small record. The walk's scratch is one per thread, so nothing is allocated for it.

A program of one root key, such as `has(_table)` or `status == "poison"`, scans the record's root members up to the key: their colons and commas are checked, a string is passed by its quotes, and a number or literal by its spelling. The member read is the one starting where the key's quoted spelling was found, so no name is compared. Where a container, an escaped name or a fault comes first, the key holds a container, or the key starts past the record's first 256 bytes, it takes the `record::Json::find` lookup instead. Past 256 bytes sonic-rs's SIMD skip costs less than the scan, and the lookup checks every value it passes, so a bad escape before a late key is `Malformed`. On a transport filter's 195-byte record, PGO and BOLT builds pinned to one core of the bench host, medians of rounds 2-5 of 5 alternating (1 Dec 2026, per-round spread under 1.11):

| Filter, record | Lookup | Root scan |
| --- | --- | --- |
| `has(_table)`, first key | 45.4 ns | 28.9 ns |
| `status == "poison"`, second key, 48 B | 80.4 ns | 50.3 ns |
| The third of five `has()` rules to hold | 97.3 ns | 74.8 ns |
| `has(status)`, absent | 25.6 ns | 22.6 ns |
| `host == "h1"` after 60 strings, 2.6 KB | 1,024 ns | 997 ns |

`cargo bench --bench expr --all-features -- expr_tier1` runs them.

- A root key whose quoted spelling, `"key"`, is nowhere in a record with no `\u` escape is `MissingRoot` with no read, even in a record broken in the middle, unless the record is cut short, which is `Malformed` first. An empty key, or one holding `"`, `\`, `/` or a control character, is always read. `record::Json::find` keeps the same rule.
- A value read is checked in full. A value passed over is read by its brackets and quotes only.
- A value is `Malformed` when the record isn't UTF-8 up to its end. A path that finds nothing is `Malformed` when the record isn't UTF-8 at all.
- Of two equal keys the first wins.
- The byte entry points, `eval`, `matches` and `matching`, skip a byte order mark at the start.
- A record that opens as an object must have `}` as its last byte but white space, or it is `Malformed`. That check reads the two ends only. It refuses a record cut short before a last `}` and text after the record that doesn't end in one. It passes a record cut short at an inner `}`, text that ends in `}`, two objects in a row, and a trailing comma, and a read stops at the value it finds. `Options::with_whole_record(true)` checks the whole record is one JSON value first, which refuses all of those. It costs 3 to 4 times a read: 13,981 instructions on a record of 15 fields, where a read of one key is 4,928.

Another `Record` is read one path at a time as leaves need them.

`Program::compile_in`, `ValueProgram::compile_in` and `ProgramSet::compile_in` add the paths they read to one `record::ReadsBuilder`, and `eval_in` and `matching_in` take a `record::Stage` of the set it builds. Every consumer then shares each read from the record's root. On raw JSON the first consumer reads the whole set in one pass with `Stage::fill`, and on any other record each path is read on its first use. A value below a field is still read by each consumer that asks for it. Under `dotted_root_keys`, a root key holding a dot that the record has clears only the reads it outranks.

## Threads, display and tests

`Program` is `Send + Sync`. `eval` allocates only to decode a string value that holds an escape.

`Program` displays as one line naming each leaf's check, for a startup log:

```text
or(not(and(Eq(a.b, Str("x")), memmem(c, "yz"))), prefix(d, "q"))
```

`crates/grippo/src/sub/expr/expr/cel_interpreter_tests.rs` runs 4,096 generated filters, 2,048 value expressions and 1,024 sets over generated records through cel 0.16.1's interpreter on the same context, compact and pretty-printed. The two must give the same result every time, and the one-pass and lazy reads of the same bytes must agree. The named cases there are a pilot deployment's DNS filters, the type, presence and number edges, the `size()` and `int()` edges (multi-byte strings, empty values, missing fields, a string that isn't an int, and a double past `i64`), a NaN against each ordering, and how deep a `+` chain may go. Every line of the naughty-strings list runs through `size()` on both sides.
