# JSON

Field paths read from a raw JSON record in one pass with no value tree (`json`), a record's top-level keys found, stripped and set on its raw bytes (`json`), and a nesting-depth guard for untrusted JSON (`json`). `depth_within(payload, max)` says whether a payload nests no deeper than `max`, without recursion, for a caller about to run a recursive parse. It isn't a validator, and `MAX_DEPTH` is 64.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::json` | `json` | `crates/grippo/src/sub/json/json/paths.rs`, `crates/grippo/src/sub/json/json/literals.rs` | `Paths::new`, `Paths::read_with`, `LiteralRowSet::new`, `LiteralRowSet::matching_with`, `LiteralRowSet::matching_values` |
| `grippo::path` | `json`, `parse`, `scrub` or `xml` | `crates/grippo/src/sub/core/path.rs` | `Path::parse`, `Path::from_keys`, `Path::from_pointer`, `Path::whole_key_first`. `json::Path` is the same type, and it displays as `Path::parse` reads it back, a whole-key-first path as its text |
| `grippo::json` | `json` | `crates/grippo/src/sub/json/json/keys.rs` | `KeyIndex::read`, `KeyIndex::read_tail_first`, `Members::splice`, `Members::check` |
| `grippo::json` | `json` | `crates/grippo/src/sub/json/json.rs` | `depth_within` |

## Field paths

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

`Paths` compiles once and is `Send + Sync`, so one set serves every worker. `Slots` is each worker's scratch: once it has grown to the set's size, a read allocates nothing. A value's text borrows from the record, and `Raw::to_str` decodes a string, copying only when it holds an escape.

| Constructor | Reads `a.b` as | For |
| --- | --- | --- |
| `Path::parse("a.b")` | key `a`, then key `b`. `["a.b"]` is one key with a dot in it, as a JSON string, and `a["b.c"].d` mixes the two | paths in config |
| `Path::from_keys(["a", "b"])` | the keys given, dots and brackets left alone | a caller that splits its own paths |
| `Path::from_pointer("/a/b")` | a JSON Pointer (RFC 6901), `~1` read as `/` and `~0` as `~`. A segment like `0` or `12` is a key in an object and a position in an array. `""` is the root: the whole record | paths written as pointers |
| `Path::whole_key_first("a.b")` | the key `a.b`, else key `a` then key `b` | records mixing nested objects and literal dotted keys |

Whole key first tries each grouping of the dotted parts, and the first that finds a value wins. The whole text as one key comes first, then each dot from the left as a step, the rest read the same way inside that key's object. So `a.b.c` tries `a.b.c`, then `a` > `b.c`, then `a` > `b` > `c`, then `a.b` > `c`. On `{"a":{"b.c":1},"a.b":{"c":2}}` that's 1, where splitting on every dot finds nothing. A path of `n` parts has `2^(n-1)` groupings, so it takes at most `MAX_DOTTED_PARTS` (8).

`Path::parse("data[0].x")` reads element 0 of the array at `data`, then its key `x`. An index past the array's end is `MissingField`, and an index step on an object, or a key step on an array, is `WrongParentType`. The record itself may be an array, as in `[0].message`. `Raw::span` gives a found value's offsets in the record, for a caller that slices it or splices around it. The root path reads the record's first value, whatever its type, to its end: `Found` for the whole value, `Malformed` when it is cut short. Only `from_pointer("")` makes one, and it displays as empty text, which `Path::parse` and `from_keys` still reject.

| Slot | Means | On `{"a":{"b":[1]}}` |
| --- | --- | --- |
| `Found(raw)` | the value's exact text and its `Kind` | `a.b` gives `[1]`, an array |
| `MissingRoot` | the path's first key isn't in the record | `x.y` |
| `MissingField(i)` | key or index `i` of the path, after the first, isn't there: the last step's key is absent, its index is past the array's end, or an earlier step is absent | `a.c` gives 1, `a.b[1]` gives 2 |
| `WrongParentType(i)` | the value that should hold step `i` isn't an object for a key or an array for an index, 0 being the record | `a.b.c` gives 2 |
| `Malformed` | the record is malformed where the path was read | `a` on `{"a":tru}` |

`MissingRoot` and `MissingField` are the names `xml::Slot` and `record::Miss` use, and the index tells a missing root from a missing field below it, as CEL's errors do. A whole-key-first path that finds nothing gives the miss of its plain reading, every dot a step.

## Many equals rows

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

`LiteralRowSet` answers a rules table's `field equals literal` rows together. Each path is read once with `Paths`, and its rows are one hash lookup on the value found, so 1,008 rows on one path cost one read and one lookup. `matching` gives every row true on the record, by its position in the rows, and `first` the lowest, for a table that stops at its first match.

When a field's value comes from somewhere other than the record's bytes, such as an override, `matching_values` and `first_value` take the values you've read: one `Scalar` per path of `paths()`, in order, `None` where there's none. Each compares as the record's own value would. `rows_for(path, value, f)` hands `f` the matching rows on one path as borrowed slices in row order, with nothing allocated, for a loop that reads them in place.

## Equals rows on any record

`record::LiteralRowSet::new(rows)` takes the same rows and answers them on any `record::Record`: a raw line, parser `Fields` or XML as well as JSON. Each path is read as `Record::find` reads it, and a path with an array index finds nothing on a record read by keys. `matching_record(record, &mut out)` lists every row true. `first_record(record)` reads the paths lowest row first and stops once no path left can give a lower row. `matching_in(&mut stage, &mut out)` reads through a `Stage` shared with other consumers after `new_in(rows, &mut builder)`. On raw JSON bytes, `json().matching_with` reads every path in one pass.

`Compare::Text` matches the value's text as the record writes it: a string decoded, a number or `true` and `false` as written. So `"123"` matches `123` and `"123"`, and `"1.50"` matches `1.50` but not `1.5`. `Compare::Str` matches a string only, as CEL's `==` with a string literal does. Null, an object, an array, a missing path or a malformed read matches no row.

`Compare::Number` reads a number as `serde_json` prints it, the way a rules engine reads one from raw bytes and from a `serde_json::Value` alike. `1.50` reads `1.5`, `1e2` reads `100.0`, `-0` reads `-0.0`, `18446744073709551616` reads `1.8446744073709552e+19` and an integer reads as written. The literal is read the same way when the index is built, so `"1.50"` matches `1.5`, `1.50` and `15e-1`, but `"1e2"` doesn't match `100`. A literal that isn't a JSON number, such as `"abc"` or `"1e400"`, stays as written. A string or a bool matches the literal as written, as `Compare::Text` reads it, so `"1.50"` matches the string `"1.50"` but not `"1.5"`.

`Compare::Number` needs the `json-compare-number` feature, because it prints with `serde_json`, and so it agrees with a rules engine under whatever `serde_json` features the build turns on. An integer of up to 18 digits is compared as written with no parse. Any other number on a path with a `Compare::Number` row is parsed and printed, which allocates. `json::number_form(text)` is that print for one number: `1.50` is `1.5`, `1e2` is `100.0` and `-0` is `-0.0`.

## What a read checks and costs

- Each object on a wanted path has its colons, commas and braces checked, and each escaped key decoded in full. Keys compare decoded, so `"\u0061"` is `a`.
- A found value is checked when its slot is read: its UTF-8, a number's grammar, a literal's spelling, a string's escapes and control characters. A number isn't parsed, so `1.50` stays `1.50`.
- A value nothing wants, and the inside of a found object or array, is read by its brackets and quotes only. Bracket types aren't matched there, so validate first where that matters.
- The read stops once every wanted key has been seen. What was decided before a malformed byte keeps its answer and the rest is `Malformed`, so a record cut short never gives a shortened value.
- The first of two equal keys wins, as sonic-rs lookups take it. The walk recurses only as deep as the longest path, so it's stack-safe at any nesting.

`crates/grippo/src/sub/json/json/paths/tests.rs` writes each generated record compact, spaced, with escaped keys and strings, and both. Every slot agrees with `serde_json` reading the same text into a tree, on value text, type and miss kind, and a record cut at any byte keeps each answer or gives `Malformed`.

The paths compile to a tree of keys, each node's children sorted by length then bytes, so a key costs a scan to its closing quote and a binary search. An unwanted string is skipped with `memchr2`, and an unwanted object or array 64 bytes a step on the byte classes `depth_within` uses.

`crates/grippo/benches/json_paths.rs` runs it against four sonic-rs readings of the same records. `each` is one `get_from_slice` per path from the start of the record. `prefix` is one lookup per first key two or more paths share, then each path inside that value, as `grippo::expr` reads. `many` is `get_many` over a `PointerTree`, which returns a `Vec` per record. `dom` parses into a `serde_json::Value`, then looks up each path. A column loader that measured both found `dom` 2.7x faster than `each` at 30 paths, so it's the bar. Records are flat or nested, about 1 KB, or with 16 KB of unwanted fields between the first 15 wanted keys and the last 15. The paths are 1, 4 or 8 of the first or last keys, or all 30.

## Top-level keys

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

`KeyIndex` is each worker's scratch. Once it has grown to the widest record, a read allocates nothing, and a splice allocates only past the caller's buffer to park a value or to compare two strings that both hold escapes. A read walks the top level once with `Paths`' skipping. `Member::name` decodes the key, so `{"\u0074enant":1}` is `tenant`. `Member::value` checks the value as `Values::get` checks a found one, and `Member::value_span` gives its offsets.

| Edit | Does |
| --- | --- |
| `Edit::strip(name)` | removes every member named `name`, and its comma |
| `Edit::set(name, value, park)` | puts `value` in the first member named `name`, its key kept as spelled, and removes the rest. With none, adds it before the closing brace |
| `Text::string(s)` | `s` as a JSON string, escaped as `serde_json` escapes it |
| `Text::json(text)` | one JSON value as written, checked as a found value is |
| `Text::from(raw)` | a found value, moved to another record |

| Park | A value a set replaces or removes |
| --- | --- |
| `Park::Never` | is dropped |
| `Park::Always(suffix)` | is kept as `<name><suffix>` |
| `Park::IfChanged(suffix)` | is kept unless it equals the new value: the same text, or the same string however escaped |

A parked name skips any the record holds, the edits name or an earlier park took: `<name><suffix>`, then `_2`, `_3` and on. Added and parked members go before the closing brace edit by edit, each set's parked values in record order. Two edits naming one key is `KeyError::SameKey`.

Every member no edit names keeps its bytes, its place and the whitespace around it, so `1.50` stays `1.50` where a parse and write gives `1.5`.

Duplicates: `count` says how many members decode to a name, `first` gives the one `Paths` takes and `last` the one `serde_json` keeps. Both edits act on every one of them, and under `Park::Always` a set parks every value they held, in record order, so none is lost.

A member below the top level is stripped through its parent. Read the record, then read the parent member's object from its `value_span`, and splice the key out of that. Then set the parent to the spliced object with `Text::json`, or strip the parent when the object is left empty. The rest of the record keeps its bytes, so `1.50` stays `1.50`. `strip_nested` in `crates/grippo/src/sub/json/json/keys/tests.rs` does it for `event.original`.

## What a key read checks

- The braces, colons and commas of the top-level object, each key in full (its escapes, no raw control character, UTF-8), and nothing but whitespace after the closing brace. A byte-order mark isn't JSON, so strip it first.
- A record that isn't an object is `KeyError::NotAnObject`, by its first byte. Anything else is `KeyError::Malformed` with the offset of the token being read.
- A value is read by its extent only, as `Paths` passes over one, and checked only when `Member::value` asks. So a splice of valid JSON writes valid JSON, and a fault inside a value no edit touches is copied through as it was.
- `Members::check` reads every value in full, for a stage that must reject what `serde_json` rejects: each string's escapes, a lone surrogate included, and UTF-8, each number and that it's finite as an f64, and nesting within `serde_json`'s 128 levels. Call it after the read and before the splice. It returns `KeyError::Tail` for members from a tail read.

## Keys appended at the end

`KeyIndex::read_tail_first(record, names)` is for keys a stage appends, read by a later one. From the closing brace back it reads each member whole: a string, number or literal value, its colon and key, and the comma or opening brace before it. It stops once every name has been seen, with `is_whole` unset, and reads every member if it reaches the opening brace. A member it doesn't want, a container value, or anything else sends it to the forward read, so a record that doesn't end in the keys costs its last members read backwards and then the full read.

`last(name)` gives the forward read's answer either way, for a name asked for. In a tail read, `count` and `first` speak only of the members read, and a splice is `KeyError::Tail`. A fault before the members read goes unseen.

`crates/grippo/src/sub/json/json/keys/tests.rs` writes generated objects, keys repeated, compact, spaced, with escaped keys and strings, and both. The index gives every member's decoded name and exact spans. A splice of random strips and sets gives the members a model of these rules expects, `serde_json` reads it as the same object, and every other member's bytes come through in order. A tail read gives the forward read's last member for every name. The consumers' cases sit in tables beside them, with the malformed records each rejects.

`crates/grippo/benches/json_paths.rs` group `json_keys` runs `strip_one`, `set_one` and `probe_tail` on the flat records, small and large, against `serde_json` parsing each record into a `Value`, changing it and writing it back.
