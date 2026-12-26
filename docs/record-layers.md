# Layers

A layer reads a field, or a body, as another format, and writes an edit back through it. It sits on the sources in [records](record.md).

## Reading a layer

`LayerPlan` (with `parse` and `xml`) reads a field, or a body a parser hands on, as another format, up to `MAX_LAYERS` (8) hops deep. The chain grammar names the layers, the same string a parse plan takes, so one config names them for parsing, CEL and scrub alike.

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

- The first hop is the record's format.
- A field hop's layer sits at its field, so `doc.Event.ID` is the element `ID` in the document held in `doc`.
- A body hop's layer sits at the key its prefix names, the first parser's name by default, as a parse writes it. After `syslog > cef` the CEF fields are under `cef`.
- `ndjson` is read as `Json` and `xml` as `Xml`, in place. Any other name is a parser from the registry, and its fields read as `&Fields` do. `(cef, leef)` takes the first that reads the value.
- No pair of formats is special: `syslog > cef > field("msg"):ndjson > field("x"):xml` reads XML in a JSON value of a CEF field in a syslog body.

A layer opens lazily and reads in place:

- A layer opens the first time a path reaches into it, once a record, into the `LayerCache` the caller holds for that record. A path that stays in the record never opens it. `LayerCache::opened` counts each layer opened or tried.
- A layer's bytes are borrowed when the value holds no escape. They are decoded once into the cache when it does, as XML in a JSON string is.
- A layer's whole record, at its mount, is a `List` to `kind` for a JSON list, else a `Map`, and its `text` is the value as written.
- A value its format doesn't read stays the value it is: `doc == "plain"` where `doc` isn't a document.
- A key missing at a layer's root is `MissingField`, since the layer sits below the record's root.
- `plan.over(base, &cache)` takes the first layer as a source the caller already holds, so a `Json` base keeps JSON's own reads for every path that stays in it. Reads inside a layer are that source's own, so the only dispatch is at a layer's edge. A JSON base answers every read with `Malformed` when it opens with a byte order mark or as an unclosed object or array, or, under `LayerCache::checked`, when it isn't one whole JSON value. A body the first hop hands on isn't known this way, so a body hop after it reads nothing.
- `plan.open(bytes, &cache)` reads the first hop's format itself, a parser's included, and is the one `splice` writes back.

## Decoders and rejected hops

- A body hop after a decoder (`field("payload"):base64 > gzip > ndjson`) sits where the decoder does, with no key of its own. So `payload.user` is the decoded JSON's `user` and a walk visits it there.
- The layers reject these hops when they compile:
  - `each`, a list or glob of fields, `auto`, and a fallback other than `raw`
  - a prefix on the first hop or a field hop
  - a body hop after formats that hand none on, such as `syslog > cef > kv`, as CEF has no body (`Parser::hands_on_body`)
  - more than `MAX_LAYERS` (8) hops
- A field hop over XML names elements and `@attributes` by local name, so an index, predicate, namespace prefix or wildcard is rejected when the layers compile.
- A lookup's value at a field hop's path that the walk names otherwise, as a keyed `Xml` base does, leaves the record unread.

## Writing layers back

`Layered::splice(edits, out)` writes the record back innermost layer first. Each layer's edits go in with its own writer: `Json::splice_strings`' JSON strings, `Xml::splice_text`'s escaped text, or a parser's field spliced where its value sits.

- A layer's new bytes then replace the value it was read from in the layer before, in that layer's escaping: a JSON value of the kind it was, XML text, a parser's escaped value, or the body span as it is.
- A value the parser decoded is found again where `Parser::locate_all` says it was read, else by its escaped form.
- A parser's layer is parsed again after the write, and one whose fields don't read back as written is `Malformed`.
- A write through a decoder's layer is `Malformed` too, since it would need the bytes encoded again.

`xml` and `ndjson` layers are written by `Xml` and `Json` themselves. `format::w3c::W3c` reads W3C extended logs a line at a time, not as a parser, so no layer reads them.

## How parsers escape

A parser escapes a value through `Parser::escape_value`, which returns `None` where the format can't hold it. The default writes the value as it is over the field's span, so a parser that doesn't say how it escapes, grok included, takes a value that reads back and the re-parse rejects the rest.

- `kv` writes a value plain, else quoted with `\` before each backslash and the quote.
  - A quoted value replaced takes its quotes with it, unless other text follows them.
  - A value that starts with a delimiter takes a quote seen an even number of times before it, so it can't close a quote a bare key opened, and is rejected where there's none.
  - The line reading rejects a value that isn't UTF-8 and, where `"` isn't a quote, one holding every quote. The Elasticsearch reading has no quotes and rejects a value it can't write plain.
- `csv` writes a value plain, else quoted as RFC 4180 has it, each quote doubled. It rejects whitespace around the value under `trim` (the Elasticsearch dialect quotes it instead), and a NUL under `strip_nul`.
- `cef` writes a backslash before each backslash and pipe in the header, and `\\`, `\=`, `\n` and `\r` in the extension.
  - A value read with a backslash that escapes nothing, such as `C:\Users`, is found by `locate_all` and written with that backslash doubled.
  - The reader trims other whitespace off the record's last value, so a write ending it in some is `Malformed`.
- `leef` writes a value as it is, because the reader undoes no escape. It rejects a header field holding an unescaped `|` or ending in a lone `\`, and an attribute holding the separator or ending in a line end.
- `syslog` escapes `"`, `\` and `]` in an SD-PARAM value and writes a header field as it is. Past the read-back check it rejects nothing.
- `gelf` writes a JSON string and rejects a value that isn't UTF-8.
- `cri` and `dissect` write a value as it is and, past the read-back check, reject nothing.
