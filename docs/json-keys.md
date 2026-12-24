# JSON top-level keys

Find, strip and set a record's top-level members on its raw bytes, and unwrap JSON held in a string. To read values by path, see [JSON](json.md).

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
            // The record names its tenant twice: reject it.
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
