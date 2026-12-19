# JSON

Read field paths from a raw JSON record in one pass with no value tree. Find, strip and set a record's top-level keys on its raw bytes. Check the nesting depth of untrusted JSON before a recursive parse: `depth_within(payload, max)` says whether a payload nests no deeper than `max`, without recursion. It isn't a validator, and `MAX_DEPTH` is 64.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::json` | `json` | `crates/grippo/src/sub/json/` | `Paths`, `LiteralRowSet`, `KeyIndex`, `unwrap_strings`, `depth_within` |
| `grippo::path` | `json`, `parse`, `record`, `scrub` or `xml` | `crates/grippo/src/sub/core/path.rs` | `Path` |

`json::Path` is the same type as `grippo::path::Path`. A path from `Path::parse` or `Path::from_keys` displays as `Path::parse` reads it back. A pointer's step that reads as a key or an index displays as the key, a whole-key-first path displays as its text, and the root displays as empty text, which `Path::parse` rejects.

## Field paths

Read named fields from a record in one pass:

```rust
use grippo::json::{Path, Paths, Slot, Slots};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let batch: [&[u8]; 1] = [br#"{"event":{"dns":{"type":"query"}},"labels":{"app.kind":"web"},"ResourceAttributes.service.name":"api"}"#];
    let paths = Paths::new([
        Path::parse("event.dns.type")?,
        Path::parse(r#"labels["app.kind"]"#)?,
        Path::whole_key_first("ResourceAttributes.service.name")?,
    ]);
    let mut slots = Slots::new();
    for record in batch {
        let values = paths.read_with(record, &mut slots);
        if let Some(Slot::Found(v)) = values.get(0) {
            // v.text() is the value as the record spells it, v.kind() its type.
        }
    }
    Ok(())
}
```

`Paths` compiles once and is `Send + Sync`, so one set serves every worker. `Slots` is each worker's scratch: once it has grown to the set's size, a read allocates nothing. A value's text borrows from the record. `Raw::to_str` decodes a string and copies only when it holds an escape.

These constructors build a path:

| Constructor | Reads `a.b` as | For |
| --- | --- | --- |
| `Path::parse("a.b")` | Key `a`, then key `b` | Paths in config |
| `Path::from_keys(["a", "b"])` | The keys given, dots and brackets left alone | A caller that splits its own paths |
| `Path::from_pointer("/a/b")` | A JSON Pointer (RFC 6901) | Paths written as pointers |
| `Path::whole_key_first("a.b")` | The key `a.b`, else key `a` then key `b` | Records mixing nested objects and dotted keys |

- In `Path::parse`, `["a.b"]` is one key with a dot in it, as a JSON string. `a["b.c"].d` mixes the two.
- In a pointer, `~1` reads as `/` and `~0` as `~`. A segment like `0` or `12` is a key in an object and a position in an array. `""` is the root, the whole record.

Whole key first tries each grouping of the dotted parts, and the first that finds a value wins. The whole text as one key comes first. Then each dot from the left is a step, and the rest reads the same way inside that key's object. So `a.b.c` tries `a.b.c`, then `a` > `b.c`, then `a` > `b` > `c`, then `a.b` > `c`. On `{"a":{"b.c":1},"a.b":{"c":2}}` that gives 1, where splitting on every dot finds nothing. A path of `n` parts has `2^(n-1)` groupings, so it takes at most `MAX_DOTTED_PARTS` (8) parts.

`Path::parse("data[0].x")` reads element 0 of the array at `data`, then its key `x`. The record itself may be an array, as in `[0].message`.

- An index past the array's end is `MissingField`, or `MissingRoot` when it is the path's first step on a root array.
- An index step on an object, or a key step on an array, is `WrongParentType`.
- `Raw::span` gives a found value's offsets in the record, for a caller that slices it or splices around it.

The root path reads the record's first value to its end, whatever its type. It is `Found` for the whole value and `Malformed` when the value is cut short. Only `from_pointer("")` makes one.

A read gives one of these slots for each path:

| Slot | Means | On `{"a":{"b":[1]}}` |
| --- | --- | --- |
| `Found(raw)` | The value's exact text and its `Kind` | `a.b` gives `[1]`, an array |
| `MissingRoot` | The path's first key isn't in the record | `x.y` |
| `MissingField(i)` | Step `i`, after the first, isn't there | `a.c` gives 1, `a.b[1]` gives 2 |
| `WrongParentType(i)` | The value holding step `i` has the wrong type | `a.b.c` gives 2 |
| `Malformed` | The record is malformed where the path was read | `a` on `{"a":tru}` |

- `MissingField(i)` covers an absent last key, an index past the array's end and an absent earlier step. `i` counts the path's steps from 0 at the record.
- `WrongParentType(i)` means the value that should hold step `i` isn't an object for a key or an array for an index.
- `MissingRoot` and `MissingField` are the names `xml::Slot` and `record::Miss` use. The index tells a missing root from a missing field below it, as CEL's errors do.
- A whole-key-first path that finds nothing gives the miss of its plain reading, every dot a step.

## Many equals rows

Check many `field equals literal` rows against one record:

```rust
use grippo::json::{Compare, LiteralRowSet, Path, Slots};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let record: &[u8] = br#"{"data_stream":{"dataset":"system.auth"},"event":{"code":"4688"}}"#;
    let rows = LiteralRowSet::new([
        (Path::parse("data_stream.dataset")?, "system.auth", Compare::Text),
        (Path::parse("event.code")?, "4688", Compare::Text),
    ]);
    let mut slots = Slots::new();
    let mut hits = Vec::new();
    rows.matching_with(record, &mut slots, &mut hits);
    let first = rows.first_with(record, &mut slots);
    Ok(())
}
```

`LiteralRowSet` answers a rules table's `field equals literal` rows together. Each path is read once with `Paths`, and its rows are a hash lookup on the value found. A thousand rows on one path cost one read and one lookup when they share a comparison mode, and one lookup a mode when they don't. `matching` gives every row true on the record, by its position in the rows. `first` gives the lowest, for a table that stops at its first match.

When a field's value comes from somewhere other than the record's bytes, such as an override, `matching_values` and `first_value` take the values you've read. They want one `Scalar` per path of `paths()`, in order, and `None` where there's none. Each compares as the record's own value would. `rows_for(path, value, f)` hands `f` the matching rows on one path as borrowed slices, for a loop that reads them in place. Rows that share a mode come as one slice, and a path with mixed modes gives a slice a mode, each in row order. It allocates only to read a `Compare::Number` value that isn't a plain integer.

## Compare modes

A row compares a value with its literal in one of three modes:

- `Compare::Text` matches the value's text as the record writes it: a string decoded, a number or `true` and `false` as written. So `"123"` matches `123` and `"123"`, and `"1.50"` matches `1.50` but not `1.5`.
- `Compare::Str` matches a string only, as CEL's `==` with a string literal does.
- `Compare::Number` reads a number as `serde_json` prints it, the way a rules engine reads one from raw bytes and from a `serde_json::Value` alike.

Null, an object, an array, a missing path or a malformed read matches no row under any mode.

Under `Compare::Number`:

- `1.50` reads `1.5`, `1e2` reads `100.0`, `-0` reads `-0.0` and `18446744073709551616` reads `1.8446744073709552e+19`. An integer reads as written.
- The literal is read the same way when the index is built. So `"1.50"` matches `1.5`, `1.50` and `15e-1`, but `"1e2"` doesn't match `100`.
- A literal that isn't a JSON number, such as `"abc"` or `"1e400"`, stays as written.
- A string or a bool matches the literal as written, as `Compare::Text` reads it. So `"1.50"` matches the string `"1.50"` but not `"1.5"`.
- An integer of up to 18 digits, other than `-0`, is compared as written with no parse. Any other number on a path with a `Compare::Number` row is parsed and printed, which allocates.
- `json::number_form(text)` is that print for one number: `1.50` is `1.5`, `1e2` is `100.0` and `-0` is `-0.0`.

`Compare::Number` needs the `json-compare-number` feature, because it prints with `serde_json`. It agrees with a rules engine under whatever `serde_json` features the build turns on.

## Equals rows on any record

`record::LiteralRowSet::new(rows)` takes the same rows and answers them on any `record::Record`: a raw line, parser `Fields` or XML as well as JSON. Each path is read as `Record::find` reads it, and a path with an array index finds nothing on a record read by keys.

- `matching_record(record, &mut out)` lists every row true.
- `first_record(record)` reads the paths lowest row first and stops once no path left can give a lower row.
- `matching_in(&mut stage, &mut out)` reads through a [`Stage`](reads.md) shared with other consumers, after `new_in(rows, &mut builder)`.
- On raw JSON bytes, `json().matching_with` reads every path in one pass.

## What a read checks

A read checks the objects on its paths and the values it finds, and skips the rest:

- Each object on a wanted path has its colons, commas and braces checked, and each escaped key decoded in full. Keys compare decoded, so `"\u0061"` is `a`.
- A found value is checked when its slot is read: its UTF-8, a number's grammar, a literal's spelling, a string's escapes and control characters. A number isn't parsed, so `1.50` stays `1.50`.
- A value nothing wants, and the inside of a found object or array, is read by its brackets and quotes only. Bracket types aren't matched there, so validate first where that matters.
- The read stops once every wanted key has been seen. What was decided before a malformed byte keeps its answer and the rest is `Malformed`, so a record cut short never gives a shortened value.
- The first of two equal keys wins, as sonic-rs lookups take it.
- The walk recurses only as deep as the longest path, and no deeper than 128 containers. A path that reaches deeper reads `Malformed`, so the walk is stack-safe at any nesting.

On a record with no repeated key, every slot agrees with `serde_json` reading the same text into a tree, on value, type and miss kind. `Paths` keeps a number as spelled and checks its grammar only, so `1.50` stays `1.50` where a tree prints `1.5`, and `1e400` is found where a tree rejects the record. With a repeated key `Paths` takes the first copy and `serde_json` the last. The speed against sonic-rs and a `serde_json::Value` is in [the JSON benchmarks](benchmarks.md#json-read-once).

## Top-level keys

Find, strip and set the top-level members of a record without parsing it:

```rust
use grippo::json::{Edit, KeyIndex, Park, Spliced, Text};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let batch: [&[u8]; 1] = [br#"{"tenant":"t1","msg":"hi"}"#];
    let source = "edge-7";
    let mut index = KeyIndex::new();
    let mut out = Vec::new();
    for record in batch {
        let mut members = index.read(record)?;
        if members.count("tenant") > 1 {
            // The record names its tenant twice: refuse it.
        }
        let edits = [
            Edit::strip("tenant"),
            Edit::set("source", Text::string(source), Park::IfChanged("_original")),
        ];
        out.clear();
        match members.splice(&edits, &mut out)? {
            Spliced::Unchanged(bytes) => {} // the record as it came, nothing written
            Spliced::Written(bytes) => {}   // the record as edited, appended to `out`
        }
    }
    Ok(())
}
```

`KeyIndex` is each worker's scratch. Once it has grown to the widest record, a read allocates nothing. A splice allocates only past the caller's buffer, to park a value or to compare two strings that both hold escapes. A read walks the top level once with `Paths`' skipping. `Member::name` decodes the key, so `{"\u0074enant":1}` is `tenant`. `Member::value` checks the value as `Values::get` checks a found one, and `Member::value_span` gives its offsets.

These edits change a record:

| Call | Does |
| --- | --- |
| `Edit::strip(name)` | Removes every member named `name`, and its comma |
| `Edit::set(name, value, park)` | Puts `value` in the first member named `name` |
| `Text::string(s)` | `s` as a JSON string, escaped as `serde_json` escapes it |
| `Text::json(text)` | One JSON value as written, checked as a found value is |
| `Text::from(raw)` | A found value, moved to another record |

`Edit::set` keeps the first member's key as spelled and removes the other members of that name. With no member named `name`, it adds one before the closing brace.

A set parks the value it replaces or removes like this:

| Park | Replaced value |
| --- | --- |
| `Park::Never` | Dropped |
| `Park::Always(suffix)` | Kept as `<name><suffix>` |
| `Park::IfChanged(suffix)` | Kept unless it equals the new value |

- `IfChanged` counts the same text, or the same string however escaped, as equal.
- A parked name skips any the record holds, the edits name or an earlier park took: `<name><suffix>`, then `_2`, `_3` and on.
- Added and parked members go before the closing brace edit by edit, each set's parked values in record order.
- Two edits naming one key is `KeyError::SameKey`.
- Every member no edit names keeps its bytes, its place and the whitespace around it, so `1.50` stays `1.50` where a parse and write gives `1.5`.

`count` says how many members decode to a name, `first` gives the one `Paths` takes and `last` the one `serde_json` keeps. Both edits act on every duplicate. Under `Park::Always` a set parks every value they held, in record order, so none is lost.

A member below the top level is stripped through its parent:

1. Read the record, then read the parent member's object from its `value_span`.
2. Splice the key out of that object.
3. Set the parent to the spliced object with `Text::json`, or strip the parent when the object is left empty.

The rest of the record keeps its bytes, so `1.50` stays `1.50`.

## What a key read checks

A key read checks the top-level object and, when asked, its values:

- The braces, colons and commas of the top-level object, each key in full (its escapes, no raw control character, UTF-8), and nothing but whitespace after the closing brace. A byte-order mark isn't JSON, so strip it first.
- A record that isn't an object is `KeyError::NotAnObject`, by its first byte. Anything else is `KeyError::Malformed` with the offset of the token being read.
- A value is read by its extent only, as `Paths` passes over one, and checked only when `Member::value` asks. So a fault inside a value no edit touches is copied through as it was.
- `Text::json` checks an object or array by its brackets and quotes only, so a replacement such as `[tru]` can make a valid record invalid. A splice of valid JSON with `Text::string`, or `Text::json` of a valid value, writes valid JSON.
- `Members::check` reads every value in full, for a stage that must reject what `serde_json` rejects. It checks each string's escapes (a lone surrogate included) and UTF-8, that each number is finite as an f64, and nesting within `serde_json`'s 128 levels. Call it after the read and before the splice. It returns `KeyError::Tail` for members from a tail read.

## Keys appended at the end

`KeyIndex::read_tail_first(record, names)` is for keys a stage appends, read by a later one. It reads each member whole from the closing brace back: a string, number or literal value, its colon and key, and the comma or opening brace before it. It stops once every name has been seen, with `is_whole` unset, and reads every member if it reaches the opening brace.

A member it doesn't want, a container value, or anything else sends it to the forward read. So a record that doesn't end in the keys costs its last members read backwards and then the full read.

- `last(name)` gives the forward read's answer either way, for a name asked for.
- In a tail read, `count` and `first` speak only of the members read, and a splice is `KeyError::Tail`.
- A fault before the members read goes unseen.

## Strings that hold JSON

`unwrap_strings(record, depth, &mut out)` writes each string that holds a JSON object or array as that value, in place. An API that sends `{"event":"{\"user\":\"a\"}"}` comes out as `{"event":{"user":"a"}}`. Every other byte is copied as it came, so a number past 64 bits keeps its digits and a member keeps its spelling.

- A string qualifies when it is a member's value or an array's element, and its text, decoded and less the white space around it, is one object or array read in full. A key, a scalar's text, an unfinished value and `[::1]` stay strings.
- `depth` counts the containers a string may sit in, and an unwrapped value's strings are unwrapped in turn, down to the same depth. A value that would nest the record past `MAX_DEPTH` stays a string.
- It returns `Spliced::Unchanged` and writes nothing when no string qualifies. A record with no string that may hold JSON isn't read at all, so a fault in one is `KeyError::Malformed` only once a string might hold some.

See [the record page](record.md) for reading the same paths on any source.
