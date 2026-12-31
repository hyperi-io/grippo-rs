# XML

XML documents to JSON records, mechanically: the same input always gives the same output, with no branch per source. It is the XML box in [the architecture diagram](architecture.md).

| Module | Feature | Source | Entry point |
| --- | --- | --- | --- |
| `grippo::xml` | `xml` | `crates/grippo/src/sub/xml/xml/` | `XmlRecords` |

Call it directly and hand the records to whatever reads JSON. To read one XML document as fields through the parse driver, in a chain such as `syslog > xml`, use [the `xml` parser](formats-data-reference.md#xml-documents).

These calls read a document:

| Call | Takes | Gives |
| --- | --- | --- |
| `XmlRecords` | A document a chunk at a time | Each record as it closes |
| `to_records` | A document in memory | Every record |
| `to_json` | One element | One object, never split |
| [`Paths::read_with`](#paths) | A document in memory | Each path's value as sent, or why there's none |
| [`record::Xml`](#as-a-record) | A document in memory | A record CEL and scrub read like JSON |

`XmlRecords` holds one record. Under `record: auto` it holds the document until it knows the split, or until the held bytes reach `detect_bytes`. What else it holds is bounded by `max_record_bytes` ([Limits and errors](#limits-and-errors)).

Feed bytes as they arrive and call `finish` once. Never collect a large document into one buffer to call `to_records`.

<!-- doctest: ignored, a fragment: `bytes` and `cut` are the caller's -->
```rust,ignore
let cfg = Arc::new(XmlConfig::default());
let mut stream = XmlRecords::new(Arc::clone(&cfg));
let mut out = Vec::new();
stream.feed(&bytes[..cut], &mut out).unwrap();
stream.feed(&bytes[cut..], &mut out).unwrap();
stream.finish(&mut out).unwrap();
```

`XmlRecords` can hand on whole records before a later part of the document fails, so records in `out` don't mean the document was valid. Check every `feed` and `finish`.

An Atom feed with two `entry` elements gives two records. The first:

```json
{"id":["urn:uuid:1"],"title":[{"@type":"text","#text":"Degraded API"}],"updated":["2026-11-20T02:10:00Z"],"content":[{"@type":"html","#text":"<p>Investigating</p>"}],"_xml":{"element":"entry","path":"/feed/entry","index":0}}
```

## Records

- Attributes become `"@name": "value"`, in document order.
- Every child element becomes a key holding an array of that child's values, so a record's layout never flips between one child and two.
- An element with no attributes and no children is its text. Otherwise it's an object, with `#text` when its text isn't empty.
- Text and CDATA are joined, trimmed at both ends, and kept as strings. Nothing guesses numbers or booleans. `trim_text: false` keeps `<Key> a b </Key>` as ` a b `, and still drops the indentation between child elements.
- Every record has `_xml`: its `element`, slash `path`, `index` in the document, and `context` and `soap` when they apply. `meta_key` names another key, and `meta_key: null` leaves it out.

Use `record` and `carry` to pick and fill a record. Don't post-process the whole document.

With `record: auto` the records are the elements named by the most frequent repeated child name, found by walking down from the root through elements with one child name. An Atom feed gives its `entry` elements, and a `<rows><row/>...</rows>` export gives its rows. A root with children that all differ is one record. `record: /a/b/c` picks the elements by their local names.

`carry` copies context that closed before a record into its `_xml.context`, in config order.

- An element path gives an array of its values, and a path ending `/@name` gives an attribute's string.
- An entry clears when its parent element re-opens.
- One element is carried at a time, so an element entry at or inside another's element is rejected.
- `carry` and `single` take a slash path, `/feed/entry`, or a dotted one, `feed.entry`. A name holding `.` is quoted: `feed["a.b"]`.

No two keys an element converts to are the same. The metadata key, `_xml` by default, keeps its name, then an attribute does, then an element, then the text. Any other key of that name gets `_` before it, as many as it takes to match no other key. So `<_xml>` is `__xml`, or `___xml` beside a real `__xml`, and under `text_key: value` the text beside a `<value>` element is `_value`. Under `namespaces: expand` two prefixes of one namespace can give two attributes one key, which is then a list of their values, as a repeated element's is. With the default keys, `<@x>` and `<#text>` are `malformed`.

## SOAP envelopes

A SOAP 1.1 or 1.2 envelope is unwrapped:

- Records come from inside `Body`.
- `Header` lands in `_xml.soap.header` of the first record only.
- A `Fault` is `XmlError::SoapFault`, with `to_json()` giving its version, code and reason, and any subcode, node, role and detail. Where you ask for the envelope or its `Body` as the record, with `record` or `xml::to_json`, the fault is part of that record.
- Each config lists its own `envelopes`, SOAP 1.1 and 1.2 by default. A list given replaces them, so two configs in one process can unwrap different envelopes.
- `XmlConfig::check` returns an `EnvelopeError` for two envelopes for one root or a path that is empty or has an empty step, and serde rejects the same configs with its own error.
- `dialects: off` reads an envelope like any other document.

## Limits and errors

A `<!DOCTYPE>` is rejected, so no declared entity expands. The predefined entities and character references decode. Malformed XML is an error, never a partial record, and any error ends an `XmlRecords` stream after the records before it. An attribute value holding a plain `<` or U+FFFF is read, though XML allows neither. Plain text and CDATA outside the root element are ignored.

These caps hold by default:

| Cap | Default | Unit |
| --- | ---: | --- |
| `max_depth` | 64 | Levels |
| `max_record_bytes` | 16 | MiB |
| `max_attributes` | 256 | Attributes |
| `detect_bytes` | 16 | MiB |

- `max_record_bytes` bounds what the reader holds: the open record, a SOAP header or fault, the context carried into each record, and text or an event a chunk cut short. It also bounds the bytes an open record spans, comments included.
- A chunk is copied into the reader's buffer before either cap is checked, so feed chunks well under `max_record_bytes`.
- Until `record: auto` knows the split, the reader holds the document. It settles on what it has read once the held bytes reach `detect_bytes`, checked on whole chunks, so chunk boundaries can move the split, and `detect_bytes` can exceed `max_record_bytes`.
- An element in a record's tree, a SOAP header or fault, or the context carried counts 128 bytes plus its names, an attribute 48 bytes plus its name and value, and text as held.
- Text still waiting for its end counts as it is held, and so do the names and namespace declarations of the elements still open.

A UTF-16 byte order mark or a declared non-UTF-8 encoding is decoded with `charset::Transcoder`, on encoding_rs. Bytes that don't decode are `malformed`, never replaced.

`XmlError::kind()` gives a stable label: `malformed`, `too_deep`, `record_too_large`, `too_many_attributes`, `doctype`, `encoding`, `soap_fault` or `finished`, a chunk fed after `finish` or after an error. Map it to a status or a metric label. Don't match on the error's text.

A character reference is digits alone and names a character XML 1.1 allows: `&#x1;` reads, and `&#0;`, a surrogate, U+FFFE and U+FFFF are `malformed`. `is_xml_media_type` says whether a content type is XML: `application/xml`, `text/xml` or any `+xml` type.

`XmlConfig::default()` is the behaviour above:

| Default | Change it with |
| --- | --- |
| every child is an array | `arrays: auto`, or `single` for chosen paths |
| local names, prefixes dropped | `namespaces: keep`, or `expand` for `{uri}local` |
| records found by `record: auto` | `record: /a/b/c` |
| attributes as `@name`, text as `#text` | `attr_prefix`, `text_key` |
| text trimmed at both ends | `trim_text: false` |
| SOAP 1.1 and 1.2 envelopes unwrapped | `dialects: off`, or `envelopes` for another list |
| no context carried | `carry` |
| the caps above | `limits` |

`XmlConfig` reads and writes with serde, `carry` in its order, and derives a JSON Schema under `schemars`. A `serde_json::Value` sorts object keys, so `carry` keeps its order through JSON or YAML text and loses it through a `Value`. Writing a config that wouldn't read back is an error:

- a `record`, `carry` or envelope path that is empty or has an empty step
- an empty `attr_prefix`
- two element `carry` entries where one is at or inside the other
- two envelopes for one root

## Paths

`xml::Paths` reads a few values out of a document with no records, no JSON and no tree. It's the XML twin of [`json::Paths`](json.md#field-paths): the same `Paths`, `Slots`, `Values`, `Slot` and `Raw`, read the same way, with `XmlPath` and `XmlKind` for its paths and value types.

To read a few fields from each document, compile one `xml::Paths` at start-up and keep a `Slots` per worker. Don't convert to JSON to read three values.

```rust
use grippo::xml::{Paths, Slot, Slots, XmlPath};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let batch: [&[u8]; 1] = [br#"<Event><System><EventID>4624</EventID><Provider Name="Security"/></System><EventData><Data Name="TargetUserName">bob</Data></EventData></Event>"#];
    let paths = Paths::new([
        XmlPath::parse("Event.System.EventID")?,
        XmlPath::parse("Event.System.Provider@Name")?,
        XmlPath::parse(r#"Event.EventData.Data[@Name="TargetUserName"]"#)?,
    ]);
    let mut slots = Slots::new();
    for doc in batch {
        let values = paths.read_with(doc, &mut slots);
        if let Some(Slot::Found(v)) = values.get(2) {
            // v.text() is the content as sent, v.to_str() with its entities decoded.
        }
    }
    Ok(())
}
```

The read goes through the document once. Where two steps of the set match one element, such as `a` and `a[@id="1"]`, it reads that element's content once for each. An element no path wants is skipped by counting its tags, with nothing inside it read, and the walk stops once every path has its answer. `Paths` is `Send + Sync` and `Slots` is per-worker scratch. A read allocates nothing once `Slots` has grown to the set and to the most attributes and namespace declarations one tag of a document holds, except for a namespace URI spelled with a reference.

These path forms read a document:

| Path | Reads |
| --- | --- |
| `a.b.c` | The first `c` in the first `b` in the root `a` |
| `a.b@id` | The attribute `id` of `b` |
| `a.b[2]` | The third `b`, counted from 0 as `json::Path` counts |
| `a.b[@Name="x"]` | The first `b` whose `Name` is `x` |
| `e:a.e:b` | `a` and `b` in the namespace bound to `e` |

- In `[@Name="x"]` the value is in `"` or `'` and compared decoded.
- A name with no prefix matches the local name in any namespace, so a default namespace costs nothing.
- `XmlPath::parse_prefixed(text, &[("e", "urn:...")])` binds the prefixes a path uses, and `xml` is always bound.
- A prefix in a path matches the URI the document binds, never the prefix the sender wrote.
- An attribute with no prefix is in no namespace, and `xmlns` declarations are never attributes.
- A name can't hold a `.`, and a path steps through 256 elements at most.

A read gives one of these slots for each path:

| Slot | Means | On `<a><b>1</b><c/></a>` |
| --- | --- | --- |
| `Found(raw)` | The value's bytes and its `XmlKind` | `a.b` is `Text` `1`, `a.c` is `Empty` |
| `MissingRoot` | The root element isn't the path's first step | `x.b` |
| `MissingField(i)` | Step `i` isn't in its parent | `a.d`, `a.b@id` gives 2 |
| `WrongParentType(i)` | The element that should hold step `i` is text | `a.b.x` gives 2 |
| `Malformed` | The document is malformed where the path was read | `a.b` on `<a><b>1</c></a>` |

- `XmlKind` is `Text`, `Element` (has a child element) or `Empty` (no child element, only whitespace). An attribute is always `Text`.
- An attribute counts as a step for `MissingField(i)`.

An element's text is its content between its tags, comments and CDATA included. `Raw::to_str` gives it with entities decoded, CDATA kept and comments dropped, borrowed when there's nothing to decode. It is `None` for an element with child elements. A character reference counts as text unless it spells whitespace.

## What a path read checks

A read checks:

- that an element on a wanted path closes with its own name, where the read reaches its close
- the attributes of any tag it reads an attribute or a namespace from
- on a found value, its UTF-8 and its entity references

The five XML entities and character references decode, and a `<!DOCTYPE>` is malformed, so no declared entity is ever read. A read that has every answer stops there, so an attribute can be read before its element closes. A skipped element is checked for its tag brackets and quotes only. `checking_names` checks its close tag's name too, but not of a child after the last one wanted, and the rest of the document past the last answer isn't read at all. Run a full parser over a document when it has to be well-formed throughout.

## As a record

`record::Xml`, with the `record` feature too, reads one document as a `record::Record` on the same scanner. CEL filters run on it with no JSON round trip, and `Scrubber::scrub_xml_with` scrubs it and splices each masked value back escaped. See the [XML mapping](record.md#xml-records) and [write-back](record-walk.md#writing-a-record-back).

To filter or scrub a document, use `record::Xml` and `scrub_xml_with`. Don't convert to JSON and back.

```rust
use grippo::expr::Program;
use grippo::record::Xml;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let doc: &[u8] = br#"<Event><EventData><Data Name="TargetUserName">bob</Data></EventData></Event>"#;
    let filter = Program::compile(r#"Event.EventData['Data[@Name="TargetUserName"]'] == "bob""#)?;
    let hit = filter.matches_record(Xml::new(doc));
    Ok(())
}
```

A Windows event names its `Data` elements by attribute. `with_keyed` keys them by that value, as the `xml` parser's `keyed` rules do, so scrub reads `<Data Name="Password">x</Data>` as the JSON `{"Password":"x"}` and masks it by name:

<!-- doctest: ignored, a fragment: `doc`, `scrubber`, `scratch`, `report` and `out` are the caller's -->
```rust,ignore
use grippo::record::Xml;
use grippo::xml::Keyed;

let rules = [Keyed::new("Event.EventData.Data", "Name")];
let xml = Xml::new(doc).with_keyed(&rules);
let mut edits = Vec::new();
scrubber.scrub_record_with(xml, &mut scratch, &mut report, |at, out| edits.push((at, out)))?;
xml.splice_text(&edits, &mut out)?;
```

The step `Password` then reaches the element, and `Data[@Name="Password"]` still does. Without rules, `Name` is an attribute like any other.

A path reads as `Paths` reads it, steps by local name, `[n]` and `[@attr="v"]` alike, with two differences:

- An element with no child elements is a string, so an element step below it is `WrongParentType`, empty or not.
- A walk checks the whole document, where `Paths` reads only as far as its last answer.

See [the record page](record.md#xml-records) for the XML mapping CEL and scrub use.
