# CEL filters

[CEL](https://cel.dev) is an expression language for filters you keep in config, not code: `action == "denied" && port < 1024`.

A CEL filter runs as grippo checks over a record, with no CEL interpreter. The record is raw JSON, a raw text line or the fields a parser chain wrote ([record.md](record.md)). A string compare is a length check and a byte compare, `contains` is `memchr` or a prebuilt `memmem` finder, and a number compare reads the field's text once.

The cel fallback runs the forms outside [the subset](#the-subset).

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

`eval` gives `Outcome::True`, `Outcome::False` or `Outcome::Error(kind)`. `matches` is true only on `True`. An error is what cel would raise, and what it means for a filter is the caller's call. These are the kinds a lowered filter gives, and [the fallback adds more](cel-fallback.md#errors):

| Error | Raised when |
| --- | --- |
| `MissingRoot` | the record has no such root field |
| `MissingField` | a key below a root is missing |
| `TypeMismatch` | a method or ordering is on the wrong type |
| `Malformed` | the JSON is malformed where a field was read |
| `Overflow` | `int()`, `uint()` or arithmetic is past its type's range |
| `Conversion` | `int()`, `uint()` or `double()` of a string that holds no such number |

- `&&` and `||` absorb errors as cel does: `false && error` is false and `true || error` is true. `!error` is an error. Of two errors the later one is the result, since cel raises the right-hand one.
- `==` and `!=` across unrelated types give false and true. An int and a double compare through `f64`, as cel does.
- A NaN, which a parser's float field can hold, is unequal to every number. `<`, `<=`, `>` and `>=` on it are false and raise no error.
- `startsWith`, `endsWith` and `contains` on a non-string are errors.
- grippo differs from cel on dotted names. cel reads `a.x` as the root variable `a.x` before the field `x` of `a`. grippo reads the field of `a` unless `Options::dotted_root_keys` is on, so a record keyed `"a.x"` is `MissingRoot` by default.

## The subset

These forms lower to native checks. For what `size()` and `int()` give, how a malformed record reads, `names()` and the syntax tree, see [the CEL filter reference](expr-reference.md).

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

Any other form is a `RefusalError` with the byte range of the first one. The caller then runs its own interpreter for that expression, or grippo runs it on cel ([the cel fallback](cel-fallback.md)). The rejected forms are:

- arithmetic in a filter, ternaries and macros
- `size()` or `int()` anywhere but one side of a comparison
- other conversions such as `uint()`, and other function calls
- a `!` before a comparison, `in` or `size()`, since cel reads `!a == 1` as `(!a) == 1`
- a comparison of two fields
- bytes literals
- an ordering against `true` or `null`
- operators nested deeper than cel compiles (a `+` chain of more than 96 operators)

For the two presence options, the 16 field paths a program holds and the class a refusal gives, see [the reference](expr-reference.md#presence-limits-and-refusal-classes).

## Values

`ValueProgram::compile` takes an expression that gives a value, for a computed column: `risk_score > 80 ? "high" : risk_score > 40 ? "medium" : "low"`, `bytes_in + bytes_out` or `value + "_enriched"`. A ternary's condition is any filter above and its arms are values. `+` joins fields and literals. `eval` gives a `grippo::Value` (null, bool, int, uint, float, string, or a list or object as JSON text) or the error cel would raise.

`+` follows cel. Each type adds only to the same type, so `1 + 1.5` is an error. An int or uint sum past its range is `EvalError::Overflow`. Strings and arrays concatenate. Anything else is a type mismatch, an array plus an object included.

## Sets

`ProgramSet::compile(&texts, &options)` lowers many filters over one table of field reads, for a routing table or a per-event rule list. `matching(json, &mut out)` writes the position of every filter true on the record, in order, so the caller decides which one wins. A field the set lowers is read once a record. A filter that runs on cel reads its own paths. Every filter that is exactly `field == "literal"` joins one hash lookup per field, so any number of such rows on two fields cost two lookups. Under `dotted_root_keys`, a second spelling of a path runs as an ordinary filter.

`first(json)` gives the position of the first filter true on the record, which is what `matching` lists first. Use it for a table where the first match wins. It stops once no filter left can give a lower position. That saves filter work and no field reads, since raw JSON has every field the set reads filled in the one pass `matching` makes, before the first filter runs. A record read a field at a time, such as a parser's fields, reads only the fields up to the match.

`outcomes(json, &mut out)` gives each filter's `Outcome` by position, the one `Program::eval` gives for that text alone. Use it where the caller acts on `Outcome::Error`. A rejected filter is `None`, for the caller to run itself.

With `Fallback::Refuse`, a text that doesn't lower is left out of the set and listed by `refused()` with its position, so the caller runs its interpreter for that one. With `Fallback::Cel` and `expr-cel` the set runs it on cel, and `refused()` lists the texts neither engine runs. The lowered filters of a set read at most `MAX_SET_FIELDS` (64) paths, prefixes included, so a filter can lower in a set that `Program::compile` rejects for more than `MAX_FIELDS`. A text that is otherwise accepted but takes the set past 64 fails the build with a `SetError` naming its `index`. A text rejected for any other reason is listed by `refused()`, or runs on cel under `Fallback::Cel`.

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
- A record read through `record::LayerPlan` reads each layer's paths from where the layer sits. After `ndjson > field("doc"):xml`, `doc.Event.ID` is an element of the document held in `doc`. The layer opens once a record, when a path first reaches it ([layers](record-layers.md#layers)).
- A value keeps the type its source gives it. A field a parser wrote as text, and anything from a text-only format such as syslog or XML, is a string. `cef.severity == "5"` is true and `cef.severity == 5` is false, as cel gives on a JSON string. A field with an `Int`, `Float` or `Bool` hint is that type.

## Threads and display

`Program` is `Send + Sync`.

`Program` displays as one line naming each leaf's check, for a startup log. A program that runs on cel displays as `cel(<text>)`, keeping the text's line breaks:

```text
or(not(and(Eq(a.b, Str("x")), memmem(c, "yz"))), prefix(d, "q"))
```
