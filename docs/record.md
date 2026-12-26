# Records

One way to read a record by field path, whatever holds it: JSON from a pipeline, a raw line, the `parse::Fields` a parser chain writes, or XML from an event log. CEL filters run on all four through the same trait.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::record` | `record`, and `xml` for `Xml` | `crates/grippo/src/sub/record/` | `Record` |

```rust
use grippo::Value;
use grippo::record::{Json, Kind, Line, Miss, Record};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let json = Json::new(br#"{"event":{"dns":{"type":"query"}}}"#);
    let at = json.find(&["event", "dns", "type"])?;
    assert_eq!(json.value(at)?, Value::from("query"));
    assert_eq!(json.kind(json.find(&["event"])?)?, Kind::Map);
    assert_eq!(json.find(&["host"]), Err(Miss::MissingRoot));
    Ok(())
}
```

A path is a slice of keys from the record's root, one key a step. A key is never split at a dot, so `["a.b"]` is one key. These methods read it:

| Method | Gives |
| --- | --- |
| `find(path)` | Where the value at `path` sits, an `At` |
| `find_below(at, path)` | Where the value at `path` below `at` sits |
| `kind(at)` | The `grippo::Kind` at `at`, with no allocation |
| `value(at)` | The `grippo::Value` at `at`, numbers read as CEL reads them |
| `value_exact(at)` | As `value`, but a whole number is never rounded |
| `text(at)` | The value as text, a number or bool as written |
| `visit_keys(at, visit)` | Each distinct key of the object at `at`, once, in any order |

- `value` gives null, bool, int, uint, float or string. A list or object is its JSON text.
- `value_exact` gives a whole number past `u64`, or a float past `f64`, as a `Value::Str` holding its text. A decimal that fits `f64` is still read as the nearest `f64`.
- `text` gives a string decoded, and a list or map as JSON.
- `kind` builds no list or object text.
- Where `value` reads, its kind is `kind`'s. `value_exact`'s is too, but for a number it keeps as text.
- A list's or an object's JSON has no fixed spacing or key order. A record read keeps the record's.

`At` is a small `Copy` handle, so a reader finds a parent once and reads every path below it from there. That's how `expr` reads `event` once for `event.network.direction` and `event.dns.type`. A reader that asks one record for many paths builds a `Reads` once and a [`Stage`](reads.md) for each record.

A read that finds nothing says why:

| `Miss` | When |
| --- | --- |
| `MissingRoot` | The first key isn't there, or the record isn't an object |
| `MissingField` | A key below the first isn't in its parent |
| `WrongParentType` | A step reads into a string, number, list or null |
| `Malformed` | The record is broken there, or the bytes aren't UTF-8 |
| `Refused` | `value` or `value_exact` at a layer's whole record |

`value` follows a CEL context built from JSON: a number is an int when it fits `i64`, then a uint, then a double, and `-0` is the double `-0.0`. That is `NumberReading::Cel`, and a filter compared against CEL reads it. `value_exact` is `NumberReading::Exact`, the one for a typed-column sink: an int, then a uint, and outside both the text. A `&Fields` value reads under its hint there, as `number_from_hint` does. What each reading makes of each text is in [the number readings](convert.md#number-readings). A source whose scalars are all strings, `Line` and `Xml`, has one answer for both.

Each source is a handle over borrowed data. A reader generic over `Record` is monomorphised per source, so no read goes through dynamic dispatch.

To read a field as another format, see [layers](record-layers.md). To visit every value or write new ones back, see [walking and writing](record-walk.md).

## Raw JSON

`Json::new(bytes)` reads raw JSON.

- On x86_64 and aarch64 each read is one sonic-rs lookup on the bytes, with no value tree, and UTF-8 is checked only up to the value read.
- sonic-rs builds nowhere else. There the lookup is the compiled path reader, which stops at the value in the same way, and `serde_json` reads each object on the path only to name a miss.
- A record cut short after the value, or with a stray comma or a fault past the next `,`, `}` or `]`, reads in part.
- A value with any other byte after it, past white space, is `Malformed`. So is a number or literal that ends the record, since it may be cut.
- A byte order mark first is a fault of the record. `Json::without_bom(bytes)` drops it.

A CEL filter checks a record before it reads it:

- `Json::is_closed(bytes)` checks from its two ends that a record that opens as an object has `}` last but white space. A CEL filter runs it first. It passes a record cut short at an inner `}`, two objects in a row and a trailing comma.
- `Json::is_valid(bytes)` checks the whole record is one JSON value whose numbers each read as a finite double, as `serde_json` reads them. It and `is_closed` skip a leading byte order mark, which `Json::new` treats as a fault. A filter runs it first under `Options::whole_record`.
- A repeated key reads as its first copy at every step of a path, on every route, as sonic-rs reads it.
- A root key whose quoted spelling, `"key"`, is nowhere in a record with no `\u` escape is `MissingRoot` with no lookup, even in a broken record. An empty key, or one holding `"`, `\`, `/` or a control character, is always looked up.
- `At` is the value's JSON text.

grippo reads a float correctly rounded, as Rust's parser does. Default `serde_json` reading the JSON that `value` and `value_exact` hand on can read a neighbouring value near `f64::MAX`, or overflow. `17976931348623158e292` is a finite `f64` to grippo and to `serde_json` built with `float_roundtrip`, and an overflow to default `serde_json`.

A pipeline that filters a record and then stores it where the store keeps the last copy of a key calls `grippo::json::repeated_key(bytes)` first. It walks the record once and names the first repeated key at any depth. Reject a record unless it gives `Ok(None)`, because an `Err` stops the walk before a later repeat.

## Sources

`Line::new(bytes)` is a line with no parse, read as `{"message": line}`. `Line::named(bytes, "raw")` names the field. Any other root is `MissingRoot`, and a path below the field is `WrongParentType`.

To add a source, implement `Record` on a `Copy` handle: `At`, `find`, `find_below`, `kind`, `value`, `value_exact` and `text`. A source with no numbers returns `value` from `value_exact`. `At` is whatever finds the value again cheaply: a byte span, an index, or an enum of those. A format held inside another's field is read with [layers](record-layers.md#layers), and needs no source of its own.

## Parser fields

`&Fields` (with `parse`) reads what a parser chain wrote.

- A full name splits into keys as [the field names](parse-reference.md#field-names) write them, so `cef.src` is the key `src` in the object `cef`, and `labels["app.kind"]` is the key `app.kind` in `labels`. A `[` that opens no quoted key is part of its key, as a parser that doesn't quote writes it. Two spellings of one key, `a` and `["a"]`, are one name, so they make one object or one list.
- The fields are a flat namespace, so a field `a` and fields `a.b` coexist. `find` of a path is the field of that name, else the object of the names below it, else a value inside the nearest `Hint::Json` field above it.
- `find_below(at, path)` is `find` of the place's own path and `path` joined, so a lookup in steps reads what one lookup reads.
- A name with longer names below it is an object, such as `cef` after `syslog > cef`. Its `text` is built as JSON in write order. An `Int` field's whole number is written from its digits, so one past `u64` isn't rounded.
- A name written more than once is a list.
- A name that is the whole path wins over longer names below it.
- A `Hint::Json` value is read as JSON, paths below it included.
- `Int` and `Float` values type as numbers and `Bool` as `true` or `false`. A value whose text isn't one of those is a string. `Text`, `Ip` and `Timestamp` are strings.

`fields.write_json(NumberReading::Exact, &mut out)` appends the whole record as one JSON object that `serde_json` reads, nested and listed as above, in first-written order.

- Where a name is a value and names sit below it, as XML's `x` and `x.@attr` do, the value goes in the object of the names under `#text`, as xmltodict writes it.
- A native float that isn't finite is the string `"NaN"`, `"Infinity"` or `"-Infinity"`, never `null`. Text that is no finite number (`inf`, `1e999`) is a string of that text.
- A name written more than once with names below it, or a name below that is `#text`, is `FieldsJsonError::Clash`.
- A name nested past 64 keys, a `Hint::Json` value that isn't JSON and a value that isn't UTF-8 are errors too. `out` is left as it was.

## XML records

`Xml::new(bytes)` (with `xml`) reads an XML document with `xml::Paths`' scanner, no tree and no JSON:

- The record has one root member, the root element by its local name, so `["Event", "System", "EventID"]` reads `<Event><System><EventID>`.
- A step is a local name in any namespace, and `@Name` is an attribute. Prefixes aren't read, and namespace declarations aren't attributes.
- `Data[1]` is the second `Data`, counted from 0 as `xml::Paths` counts, and `Data` alone is `Data[0]`. `Data[@Name="TargetUserName"]` is the first `Data` whose `Name` decodes to that, in `"` or `'`.
- An element with no child elements is its text, a string, entities decoded, CDATA kept and comments dropped, even when it has attributes. Its attributes are still read below it, and an element step below it is `WrongParentType`. A self-closed element is the empty string.
- An element with child elements is a map. Text beside child elements isn't a value. Its `text` is JSON: attributes as `@name`, children by local name, a repeated name as a list, and a child with attributes and text as an object with `#text`. An element nested more than 128 deep below it makes that text `Malformed`.
- Every scalar value is a string. CEL compares them as it does any text-only format: `EventID == "4624"` is true and `EventID == 4624` false.
- A read stops at the value it needs, so a fault past it isn't seen, and a `<!DOCTYPE>` is `Malformed`.
- `.with_keyed(&rules)` takes the `xml` parser's `xml::Keyed` rules. `<Data Name="User">bob</Data>` is then the member `User`. A walk and `text` show no `@Name`, though a direct lookup of `@Name` still finds it, and `Data` still reaches the element. A blank value keeps the local name. A name spelled as an attribute or an index, `@id` or `a[1]`, is reached where the element holds no such attribute or child.

`At` is an `XmlAt`: an element's `<` and content offset, or the span of an attribute value, text, comment or instruction. It belongs to the record it came from, read with the same keyed rules.

See [the scrub page](scrub.md) for masking values on these records.
