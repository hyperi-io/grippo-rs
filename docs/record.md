# Records

One way to read a record by field path, whatever holds it: JSON from a pipeline, a raw line, the `parse::Fields` a parser chain writes, or XML from an event log. CEL filters run on all four through the same trait.

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::record` | `record`, and `xml` for `Xml` | `crates/grippo/src/sub/record/record.rs`, `crates/grippo/src/sub/record/record/` | `Record` |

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

A path is a slice of keys from the record's root, one key a step. A key is never split at a dot, so `["a.b"]` is one key.

| Method | Gives |
| --- | --- |
| `find(path)` | Where the value at `path` sits, an `At` |
| `find_below(at, path)` | Where the value at `path` below `at` sits |
| `kind(at)` | What the source holds there, a `grippo::Kind`, with no list's or object's text built and no allocation |
| `value(at)` | The value as a `grippo::Value`: null, bool, int, uint, float, string, or a list or object as its JSON text. A number is read as cel reads it |
| `value_exact(at)` | As `value`, but a number is never rounded: a whole number past `u64`, or a float past `f64`, is a `Value::Str` holding its text |
| `text(at)` | The value as text: a string decoded, a number or bool as written, a list or map as JSON |

Where `value` reads, its kind is `kind`'s. `value_exact`'s is too, but for a number it keeps as text. A list's or an object's JSON has no fixed spacing or key order: a record read keeps the record's.

`At` is a small `Copy` handle, so a reader finds a parent once and reads every path below it from there. That's how `expr` reads `event` once for `event.network.direction` and `event.dns.type`. A reader that asks one record for many paths builds a `Reads` once and a `Stage` for each record, as [reads.md](reads.md) says.

A read that finds nothing says why:

| `Miss` | When |
| --- | --- |
| `MissingRoot` | The first key isn't in the record, or the record isn't an object |
| `MissingField` | A key below the first isn't in its parent |
| `WrongParentType` | A step reads into a string, number, list or null |
| `Malformed` | The record is broken where the path was read, or the bytes aren't UTF-8 |
| `Refused` | `value` or `value_exact` at a layer's whole record, which has no value |

`value` follows a cel context built from JSON: a number is an int when it fits `i64`, then a uint, then a double. That is `NumberReading::Cel`, and a filter compared against cel reads it. A typed-column sink calls `value_exact`, the `NumberReading::Exact` reading: an int, then a uint, and past `u64` the text as a string, so no integer is rounded. A `&Fields` value reads under its hint there, as `number_from_hint` does. [convert.md](convert.md#number-readings) lists what each reading makes of each text. A source whose values are all strings, `Line` and `Xml`, has one answer for both.

grippo reads a float correctly rounded, as Rust's parser does. Default `serde_json` reading the JSON that `value` and `value_exact` hand on can land a few ULPs off near `f64::MAX` or overflow: `17976931348623158e292` is a finite `f64` to grippo and to `serde_json` built with `float_roundtrip`, and an overflow to default `serde_json`.

Each source is a handle over borrowed data, and a reader generic over `Record` is monomorphised per source, so no read goes through dynamic dispatch.

## Raw JSON

`Json::new(bytes)` reads raw JSON. On x86-64 and aarch64 each read is one sonic-rs lookup on the bytes, with no value tree, and UTF-8 is checked only up to the value read. sonic-rs builds nowhere else, so there the lookup is the compiled path reader, which stops at the value in the same way, and `serde_json` reads each object on the path only to name a miss. A record cut short after the value, or with a stray comma or a fault past the next `,`, `}` or `]`, reads in part. A value with any other byte after it, past white space, is `Malformed`, and so is a number or literal that ends the record, since it may be cut. A byte order mark first is a fault of the record, and `Json::without_bom(bytes)` drops it. `Json::is_closed(bytes)` checks a record that opens as an object has `}` last but white space, from its two ends, and a CEL filter runs it first. It passes a record cut short at an inner `}`, two objects in a row and a trailing comma. `Json::is_valid(bytes)` checks the whole record is one JSON value whose numbers each read as a finite double, as `serde_json` reads them, and a filter runs it first under `Options::whole_record`. A repeated key reads as its first copy at every step of a path, on every route, as sonic-rs reads it. A pipeline that filters a record and then stores it where the store keeps the last copy calls `grippo::json::repeated_key(bytes)` first, which walks the record once and names the first repeated key at any depth. It rejects a record unless that gives `Ok(None)`, because an `Err` stops the walk before a later repeat. A root key whose quoted spelling, `"key"`, is nowhere in a record with no `\u` escape is `MissingRoot` with no lookup, even in a broken record. An empty key, or one holding `"`, `\`, `/` or a control character, is always looked up. `At` is the value's JSON text.

## Sources

`Json` reads raw bytes as the section above says. `Line::new(bytes)` is a line with no parse, read as `{"message": line}`. `Line::named(bytes, "raw")` names the field. Any other root is `MissingRoot`, and a path below the field is `WrongParentType`.

`&Fields` (with `parse`) reads what a parser chain wrote:

- A full name splits into keys as [`grippo::path`](parse.md#field-names) writes them, so `cef.src` is the key `src` in the object `cef`, and `labels["app.kind"]` is the key `app.kind` in `labels`. A `[` that opens no quoted key is part of its key, as a parser that doesn't quote writes it. Two spellings of one key, `a` and `["a"]`, are one name, so they make one object or one list.
- The fields are a flat namespace, so a field `a` and fields `a.b` coexist. `find` of a path is the field of that name, else the object of the names below it, else a value inside the nearest `Hint::Json` field above it. `find_below(at, path)` is `find` of the place's own path and `path` joined, so a lookup in steps reads what one lookup reads.
- A name with longer names below it is an object: `cef` after `syslog > cef`. Its `text` is built as JSON in write order, and an `Int` field's whole number is written from its digits, so one past `u64` isn't rounded.
- A name written more than once is a list.
- A name that is the whole path wins over longer names below it.
- A `Hint::Json` value is read as JSON, paths below it included.
- `Int` and `Float` values type as numbers, `Bool` as `true` or `false`, and a value whose text isn't one of those is a string. `Text`, `Ip` and `Timestamp` are strings.
- `fields.write_json(NumberReading::Exact, &mut out)` appends the whole record as one JSON object that `serde_json` reads, nested and listed as above, in first-written order. Where a name is a value and names sit below it, as XML's `x` and `x.@attr` do, the value goes in the object of the names under `#text`, as xmltodict writes it. A native float that isn't finite is the string `"NaN"`, `"Infinity"` or `"-Infinity"`, never `null`, and text that is no finite number (`inf`, `1e999`) is a string of that text. A name written more than once with names below it, or a name below that is `#text`, is `FieldsJsonError::Clash`. A name nested past 64 keys, a `Hint::Json` value that isn't JSON and a value that isn't UTF-8 are errors too, and `out` is left as it was.

To add a source, implement `Record` on a `Copy` handle, `kind`, `value` and `value_exact` all. A source with no numbers returns `value` from `value_exact`. `At` is whatever finds the value again cheaply: a byte span, an index, or an enum of those. A format held inside another's field is read with [layers](#layers), not a source of its own.

## XML records

`Xml::new(bytes)` (with `xml`) reads an XML document with `xml::Paths`' scanner, no tree and no JSON:

- The record has one root member, the root element by its local name, so `["Event", "System", "EventID"]` reads `<Event><System><EventID>`.
- A step is a local name in any namespace, and `@Name` is an attribute. Prefixes aren't read, and namespace declarations aren't attributes.
- `Data[1]` is the second `Data`, counted from 0 as `xml::Paths` counts, and `Data` alone is `Data[0]`. `Data[@Name="TargetUserName"]` is the first `Data` whose `Name` decodes to that, in `"` or `'`.
- An element with no child elements is its text, a string, entities decoded, CDATA kept and comments dropped, even when it has attributes. Its attributes are still read below it, and an element step below it is `WrongParentType`. A self-closed element is the empty string.
- An element with child elements is a map. Text beside child elements isn't a value. Its `text` is JSON: attributes as `@name`, children by local name, a repeated name as a list, and a child with attributes and text as an object with `#text`. An element nested more than 128 deep below it makes that text `Malformed`.
- Every value is a string. CEL compares them as it does any text-only format: `EventID == "4624"` is true and `EventID == 4624` false.
- A read stops at the value it needs, so a fault past it isn't seen, and a `<!DOCTYPE>` is `Malformed`.
- `.with_keyed(&rules)` takes the `xml` parser's `xml::Keyed` rules: `<Data Name="User">bob</Data>` is then the member `User`, with no `@Name`, and `Data` still reaches it. A blank value keeps the local name.

`At` is an `XmlAt`: an element's `<` and content offset, or an attribute value's span.

## Layers

`LayerPlan` (with `parse`) reads a field, or a body a parser hands on, as another format, to any depth. The chain grammar names them, the same string a parse plan takes, so one config names the layers for parsing, CEL and scrub alike.

```rust
use grippo::Value;
use grippo::parse::Parsers;
use grippo::record::{Json, LayerCache, LayerPlan, Record};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plan = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &Parsers::new())?;
    let record = br#"{"doc":"<Event><ID>7</ID></Event>"}"#;
    let cache = LayerCache::new();
    let layered = plan.over(Json::new(record), &cache);
    let at = layered.find(&["doc", "Event", "ID"])?;
    assert_eq!(layered.value(at)?, Value::from("7"));
    Ok(())
}
```

- The first hop is the record's format. A field hop's layer sits at its field, so `doc.Event.ID` is the element `ID` in the document held in `doc`. A body hop's layer sits at the key its prefix names, the parser's name by default, as a parse writes it: after `syslog > cef` the CEF fields are under `cef`.
- `ndjson` is read as `Json` and `xml` as `Xml`, in place. Any other name is a parser from the registry, and its fields read as `&Fields` do. `(cef, leef)` takes the first that reads the value. No pair of formats is special: `syslog > cef > field("msg"):ndjson > field("x"):xml` reads XML in a JSON value of a CEF field in a syslog body.
- A layer opens the first time a path reaches into it, once a record, into the `LayerCache` the caller holds for that record. A path that stays in the record never opens it. Its bytes are borrowed when the value holds no escape, and decoded once into the cache when it does, as XML in a JSON string is. `LayerCache::opened` counts the opens.
- A layer's whole record, at its mount, is a `Map` to `kind`, and its `text` is the value as written. A value its format doesn't read stays the value it is: `doc == "plain"` where `doc` isn't a document. A key missing at a layer's root is `MissingField`, since the layer sits below the record's root.
- `plan.over(base, &cache)` takes the first layer as a source the caller already holds, so a `Json` base keeps JSON's own reads for every path that stays in it. Reads inside a layer are that source's own: the only dispatch is at a layer's edge. `plan.open(bytes, &cache)` reads the first hop's format itself, a parser's included, and is the one `splice` writes back.

## Decoders and rejected hops

- A body hop after a decoder (`field("payload"):base64 > gzip > ndjson`) sits where the decoder does, with no key of its own, so `payload.user` is the decoded JSON's `user` and a walk visits it there.
- `each`, `auto`, a fallback other than `raw`, a prefix on the first hop or a field hop, a body hop after formats that hand none on (`syslog > cef > kv`, as CEF has no body, by `Parser::hands_on_body`), and more than `MAX_LAYERS` (8) hops are rejected when the layers compile: each has no one place in the record.
- A field hop over XML names elements and `@attributes` by local name, so an index, predicate, namespace prefix or wildcard is rejected when the layers compile. A lookup's value at a field hop's path that the walk names otherwise, as a keyed `Xml` base does, leaves the record unread.

## Writing layers back

`Layered::splice(edits, out)` writes the record back innermost layer first. Each layer's edits go in with its own writer: `Json::splice_strings`' JSON strings, `Xml::splice_text`'s escaped text, or a parser's field spliced where its value sits. A layer's new bytes then replace the value it was read from in the layer before, in that layer's escaping: a JSON string, XML text, a parser's escaped value, or the body span as it is. A value the parser decoded is found again where `Parser::locate_all` says it was read, else by its escaped form. A parser's layer is parsed again after the write, and one whose fields don't read back as written is `Malformed`. A write through a decoder's layer is `Malformed` too, since it would need the bytes encoded again.

A parser escapes a value through `Parser::escape_value`, which returns `None` where the format can't hold it. The default writes the value as it is over the field's span, so a parser that doesn't say how it escapes, grok included, takes a value that reads back and the re-parse rejects the rest. The stock parsers:

| Parser | A value goes in | Rejected |
| --- | --- | --- |
| `kv` | plain, else quoted with `\` before each backslash and the quote. A quoted value replaced takes its quotes with it, unless other text follows them. A value that starts with a delimiter takes a quote seen an even number of times before it, so it can't close a quote a bare key opened | under the line reading, a value that isn't UTF-8 or holds every quote but `"`. A value that starts with a delimiter when every quote has been seen an odd number of times before it |
| `csv` | plain, else quoted as RFC 4180 has it, each quote doubled | whitespace around it under `trim`, a NUL under `strip_nul` |
| `cef` | a backslash before each backslash and pipe in the header, `\\`, `\=`, `\n` and `\r` in the extension. A value read with a backslash that escapes nothing, such as `C:\Users`, is found by `locate_all` and written with that backslash doubled | an extension value ending in other whitespace, which the reader trims |
| `leef` | as it is: the reader undoes no escape | a header field holding an unescaped `\|` or ending in a lone `\`, an attribute holding the separator or ending in a line end |
| `syslog` | an SD-PARAM value with `"`, `\` and `]` escaped. A header field as it is | none, past the read-back check |
| `gelf` | a JSON string | a value that isn't UTF-8 |
| `cri`, `dissect` | as it is | none, past the read-back check |

`xml` and `ndjson` layers are written by `Xml` and `Json` themselves. W3C extended logs are read by `format::w3c::W3c` a line at a time, not by a parser, so no layer reads them.

## Walking a record

`Walk` adds one call to `Record`: `walk(visit)` hands `visit` every value in document order as a `Node`, a container before its members. Scrub runs on it.

| `Node` field | Holds |
| --- | --- |
| `depth` | Containers above it below the root: 0 for a root member |
| `key` | Its key in an object, `None` for a list element |
| `kind` | `Str`, `Number`, `Bool`, `Null`, `List` or `Map` |
| `at` | The same `At` `find` gives, for `text`, `value` and a write-back |

A node gives its depth and key rather than its whole path, so a caller can hold nodes and look ahead, as scrub does to spot a `[name, value]` pair. A node's path is the keys of the nodes above it, then its own. A list element adds no key.

- `Json` checks the whole record before the first call, so a broken record gives `Malformed` and no nodes. An object root isn't a node: its members are at depth 0. Any other root is one keyless node at depth 0. `At` is the value's JSON text, so a container's text, members and all, is known when it's visited.
- `Line` is one node, its field.
- `Xml` checks the whole document before the first call: tags nest and close by name, attributes are quoted and not repeated, entities decode, and only comments and processing instructions sit outside the root. The root element is a node at depth 0. Each element is followed by its attributes, keyed `@name`, one level below it, then its child elements. An element is `Map` when it has a child element, else `Str` with its attributes below it all the same. A repeated child is keyed by its local name each time, as a JSON list's elements take the list's path. Text no element or attribute holds, outside the root too, is a `Str`: `#text` beside a child element, `#comment`, or `#pi` for an instruction's data. Scrub reads a document holding `#text` value by value and with all its text joined. A credential split across sibling elements in one without `#text` is scanned per element, as JSON fields are.
- `&Fields` gives members in first-written order. Every field is reached: longer names below a name that is a path, `a.b` beside `a`, follow it as an object with the same key. A `Hint::Json` value is walked as JSON, and one that doesn't parse is a string. A name more than 64 dots deep is `Malformed`.
- `Layered` walks as its layers nest. A field layer that opens is a map in the field's place with its values below it. A body's layer follows the values of the layer that handed it on, under its key, and the field that copied the body, syslog's `message`, is left out. A layer that doesn't walk is visited as the value it is.

## Writing a record back

`bytes(at)` is `text(at)` as bytes, except that a source holding a string's raw bytes gives them as they are, UTF-8 or not. `&Fields` and `Line` do.

`Json::splice_strings(edits, out)` writes the record with each value at an `At` replaced by a JSON string, every other byte as it was. The `At`s come in document order, none inside another, as a walk gives them.

`Xml::splice_text(edits, out)` writes the document with each value at an `XmlAt` replaced by text, every other byte as it was. Element text is escaped for text and an attribute value for its quote, a carriage return, and in an attribute a tab or line feed, as a character reference so it reads back as it was. Invalid UTF-8 and characters XML can't hold become U+FFFD. A self-closed element gets a close tag. An element with child elements keeps its name and namespace declarations and loses its other attributes and its children, so the text is its only content. Edits come in any order, none inside another.
