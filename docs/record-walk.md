# Walking and writing a record

Visit every value of a [record](record.md) without knowing its paths, and write new values back into its bytes.

## Walking a record

`Walk` adds one call to `Record`: `walk(visit)` hands `visit` every value in document order as a `Node`, a container before its members. Scrub runs on it.

| `Node` field | Holds |
| --- | --- |
| `depth` | Containers above it below the root: 0 for a root member |
| `key` | Its key in an object, `None` for a list element |
| `kind` | `Str`, `Number`, `Bool`, `Null`, `List` or `Map` |
| `at` | The `At` from `find`, for reads and write-back |

A node gives its depth and key rather than its whole path, so a caller can hold nodes and look ahead, as scrub does to spot a `[name, value]` pair. A node's path is the keys of the nodes above it, then its own. A list element adds no key.

- `Json` checks the whole record before the first call, so a broken record gives `Malformed` and no nodes. An object root isn't a node, so its members are at depth 0. Any other root is one keyless node at depth 0. A container's JSON text, members and all, is known when it's visited.
- `Line` is one node, its field.
- `&Fields` gives members in first-written order and reaches every field. Longer names below a name that is a path, `a.b` beside `a`, follow it as an object with the same key. A `Hint::Json` value is walked as JSON, and one that doesn't parse is a string. A name more than 64 dots deep is `Malformed`.
- `Layered` walks as its layers nest. A field layer that opens is a map in the field's place with its values below it. A body's layer follows the values of the layer that handed it on, under its key, and the field that copied the body, syslog's `message`, is left out. A layer that doesn't walk is visited as the value it is.
- `Xml` checks the whole document before the first call: tags nest and close by name, attributes are quoted and not repeated, entities decode, and only comments and processing instructions sit outside the root.

`Xml` then visits the root element at depth 0. An element is `Map` when it has a child element, else `Str`, with its attributes below it either way.

- Each element is followed by its attributes, keyed `@name`, one level below it, then its child elements.
- A repeated child is keyed by its local name each time, as a JSON list's elements take the list's path.
- Text no element or attribute holds, outside the root too, is a `Str`: `#text` beside a child element, `#comment`, or `#pi` for an instruction's data.
- Scrub reads a document holding `#text` value by value and with all its text joined. A credential split across sibling elements in a document without `#text` is scanned per element, as JSON fields are.

## Writing a record back

`bytes(at)` is `text(at)` as bytes, except that a source holding a string's raw bytes gives them as they are, UTF-8 or not. `&Fields` and `Line` do.

`Json::splice_strings(edits, out)` writes the record with each value at an `At` replaced by a JSON string, every other byte as it was. The `At`s come in document order, none inside another, as a walk gives them.

`Xml::splice_text(edits, out)` writes the document with each value at an `XmlAt` replaced by text, every other byte as it was. Edits come in any order, none inside another.

- Element text is escaped for text. An attribute value is escaped for its quote, a carriage return, and in an attribute a tab or line feed, as a character reference so it reads back as it was.
- Invalid UTF-8 and characters XML can't hold become U+FFFD.
- A self-closed element gets a close tag.
- An element with child elements keeps its name and namespace declarations and loses its other attributes and its children, so the text is its only content.
