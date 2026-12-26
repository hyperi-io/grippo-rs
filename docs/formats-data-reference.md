# JSON, XML and binary formats: reference

Numbers, JSON, XML, config files, HTTP and the binary formats, as grippo's [stock parsers](formats.md#the-parsers) read them.

## Numbers

Most parsers write a number as the text it read, with an `Int` or `Float` hint. It is text until the sink asks. `yaml`, `msgpack`, `toml` for integers in another base, `protobuf` and the `http` status write native numbers instead. `value.number()` reads the text under an `Int` or `Float` hint as `grippo::number::Number::Int(i64)`, `Number::UInt(u64)` or `Number::Float(f64)`, and gives `None` where it won't, so the sink keeps the text. It is the `Exact` reading under a hint. Both readings are set beside every conversion in [the number readings](convert.md#number-readings):

- An `Int` hint reads a sign and digits as `Int`. `007` is 7 and `-0` is 0. Past `i64::MAX` it is `UInt`, which a signed column has to handle. Past `u64` it is `None`: a 20-digit id is never rounded.
- A `Float` hint reads any decimal as the nearest `f64`, so a grok `%{NUMBER:took:float}` is a float for `3` and for `3.5`. A value that rounds to an infinity is `None`.
- `1.5` under an `Int` hint, `inf`, `nan`, hex, and text under any other hint are `None`.

The hint says whole or float, never the spelling. A store that must be exact keeps the bytes.

## JSON records

`ndjson` reads one JSON object in one pass and writes each field as it reaches it.

- A nested key joins its parents with `.`.
- An array of two or more scalars writes each element under the array's key.
- `null` writes nothing.
- Any other array is one field of its text, hinted `Json`: one element or none, or an object, array or `null` among them, since names alone can't keep those elements apart. So `{"a":[{"x":1},{"y":2}]}` gives `a` = `[{"x":1},{"y":2}]`, and `a.x` is no match.
- An empty object below the root is one field of its text, such as `{}`, hinted `Json`.
- An empty key, or one holding `.`, `[`, `]` or `"`, is quoted, `["a.b"]` ([field names](parse-reference.md#field-names)).

- A number arrives as the text the record held: `1.50`, `-0`, a 40-digit integer. It's hinted `Float` with a `.` or an exponent and `Int` otherwise, so nothing is rounded. A number past `f64` or `u64`, such as `1e400`, is kept as written. A sink that wants a typed value calls `value.number()` ([Numbers](#numbers)).
- A string or key is borrowed from the input unless it holds an escape. A lone surrogate escape such as `\ud800` is `Malformed`.
- A `{` followed by anything but a key or `}` isn't JSON. The parser returns `NoMatch`, so another parser can take the line.
- A record that fails anywhere writes nothing. Of the three errors, `Limit` beats the other two:
  - `Limit` is a record that nests past 64 containers (the root object counted, where `serde_json` takes 127) or whose names pass their budget, cut short or not.
  - `Incomplete { len }` is a record whose root object never closes, read by its brackets and quotes. `len` is the input's length.
  - `Malformed { offset }` is the byte where reading stopped, in a record whose root closes.
- The names a record writes are bounded: past the larger of 1 MiB and 16 times the record's size in name bytes, the record is `ParseError::Limit`. Scalars read before a `null` makes their array one field count too.
- The caller bounds a record's size, at the transport or with a framer that rejects one over `max_bytes`. `multi_line` passes a longer line on whole.

grippo parses the record itself on every target. The JSON library that finds a fault's `offset` is sonic-rs on x86_64 and aarch64, and serde_json elsewhere.

## JSON record options

`Ndjson::new().arrays(Arrays::Json)` writes an array whole instead: one field under its key, its text as the record holds it, hinted `Json`, for a store that keeps an array in one column.

- `Arrays::JsonCompact` writes it as `serde_json` writes the parsed array: no whitespace, `serde_json`'s number and escape forms and its key order, so `[1, 2.50]` is `[1,2.5]`. That parses and copies each array again, and a number an `f64` can't hold, such as `1e400`, is then `Malformed`.
- `.nulls(Nulls::Keep)` writes a `null` as the field `null`, hinted `Json`.
- `.objects(Objects::Json)` writes an object below the root whole too, so `{"h":{"a":1}}` gives `h` = `{"a":1}` and not `h.a`. `Objects::JsonCompact` rewrites it as `JsonCompact` does an array.
- Under either, two or more objects in an array are written each under the array's key, as scalars are.
- So `{"a":[1,2],"n":null}` with `arrays: json` and `nulls: keep` gives `a` = `[1,2]` and `n` = `null`.

## XML documents

`xml` reads one document in one pass over quick-xml's events. `auto` takes a document that opens with `<` then a name, `?` or `!`, after an optional byte order mark. `<Event><System><EventID Qualifiers="0">4624</EventID></System></Event>` writes `Event.System.EventID.@Qualifiers` and `Event.System.EventID`.

- An element's own text is one value, written when the element closes and never trimmed. White space between child elements writes nothing. A repeated name is written again.
- A value is borrowed from the input unless it was put together: a reference resolved, or text either side of a child joined.
- Namespace prefixes and `xmlns` declarations are dropped, except a prefix that tells two attributes apart: `<a p:id="1" id="2"/>` writes `a.@p:id` and `a.@id`. A name holding `.` is quoted, so `<a.b>` writes `["a.b"]` where `<a><b>` writes `a.b`.
- `Xml::from_config("xml:events", &config)` takes `keyed` rules: `{ path: "Event.EventData.Data", attribute: "Name" }` names each `Data` element by its `Name` value, so `<Data Name="user">bob</Data>` writes `Event.EventData.user`.
- It isn't a validating parser. It checks UTF-8, end tags, comments, no attribute name twice in an element, one root with only white space outside it, and every reference.
- A reference names a character as XML 1.1 allows one, so `&#x1;` in a command line reads, and `&#0;`, a surrogate, U+FFFE and U+FFFF don't. A control character as a raw byte reads too.
- A `<!DOCTYPE>` is rejected, so no entity is ever defined.
- A document that fails anywhere writes nothing. Nesting past 64 elements, more than 256 attributes on one, or names past the JSON parser's budget is `ParseError::Limit`.

`xml::to_records` is the tool for a document that holds many records, a SOAP envelope or another encoding ([the XML page](xml.md)).

## Config and binary layers

These formats run once a file or a message, or they're binary. Their features are off by default. A chain names one like any parser, once [`yaml`, `toml` and `msgpack` are registered](formats.md#the-parsers).

| Parser | Built with | Crate |
| --- | --- | --- |
| `ini`, `properties`, `dotenv` | `Ini::new(IniSyntax)` | configparser for INI, a line scan for the rest |
| `yaml` | `Yaml::new()` | noyalib |
| `toml` | `Toml::new()` | toml |
| `http`, `headers` | `Http::new(HttpKind::Message)`, `HttpKind::Headers` | httparse |
| `msgpack` | `Msgpack::new()` | rmpv |
| `protobuf` | `Protobuf::new(descriptor_set, "acme.v1.Event")?` | prost-reflect |
| `otlp` | `Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord")?` | prost-reflect, with the OTLP logs schema built in |

- Pass `IniSyntax::Ini`, `IniSyntax::Properties` or `IniSyntax::Dotenv` to `Ini::new`.
- `ini` writes a key under `[section]` as `section.key`, and one before any section as `key`. Keys keep their case, `=` or `:` splits a pair, a key with no value writes nothing, and the last of a repeated key wins. Values are copied. A section's name is written with each of its keys, and a document whose names come to more than 1 MiB and 16 times its length is `ParseError::Limit`.
- `properties` follows Java's reading. `=`, `:` or white space ends a key, `#` or `!` opens a comment line, a trailing `\` joins the next line, and `\t`, `\n`, `\r`, `\f` and `\uXXXX` are undone. `server.port` writes `["server.port"]`. The last of a repeated key wins.
- `dotenv` reads `KEY=value` lines, with `export` allowed in front. Single quotes keep the text as written, double quotes undo `\n`, `\r`, `\t`, `\\`, `\"` and `\$`, and a bare value runs to a `#` comment that follows a space, so `KEY= # note` is empty. The last of a repeated key wins. `$NAME` stays as written, because nothing reads the host's environment.

## YAML, TOML, MessagePack and protobuf

The tree formats, YAML, TOML, MessagePack and protobuf, name fields as [`ndjson`](#json-records) does and hold its bounds: 64 containers deep, the root counted, and the name bytes a document may write. A document that fails anywhere writes nothing.

- `yaml` reads YAML 1.2. A document past 1,024 aliases or 10 for each anchor, or whose aliases expand to more than 100 times the events read, is `ParseError::Limit`, as is one past noyalib's node and event counts. An integer is written in decimal and a float in its shortest form. It takes one document an input: split a stream with `multi_line` framing, `start: "---"` and a `max_lines` above the longest document. A second document in one input is `Limit`, and a document that is neither a map nor null is no match. A null or empty document is `Done` with no fields.
- `toml` writes a table's keys in key order, or in the document's when another crate in the build turns on the `toml` crate's `preserve_order`. `[[server]]` tables are one field, `server`, the tables' JSON text. Hex, octal and binary integers are written in decimal up to `i64::MAX` and as written past it, a date or time is hinted `Timestamp`, and `inf` and `nan` are text.
- `msgpack` borrows strings and binary values. A number or boolean key is written as its text, and an extension value as its data bytes. A top-level array writes each element but a nil under its index, so Fluent Bit's `[time, {record}]` is the fields `[0]` and `[1].log`, and a list inside the array is one field a value when it holds two or more scalars and no nil, else one JSON field. In a field of JSON text, binary and extension data that isn't UTF-8 is base64. Bytes after the map or array are `Malformed`, as is the reserved marker 0xc1 anywhere a value starts.
- `auto` never picks `msgpack`. A transport that chooses a decoder before it has a chain asks `grippo::format::msgpack_looks_like(payload)` (`grippo.format.msgpack_looks_like` in Python, and `Msgpack::looks_like` calls it): a map or array marker byte (0x80 to 0x9f, 0xdc to 0xdf) on bytes that aren't UTF-8. It needs the `parse` feature and not `format-msgpack`, so it adds no `rmp` or `rmpv` to a build.
- `protobuf` reads the descriptor set `protoc --descriptor_set_out` writes, in base64 as `descriptors` in settings, with the full name of the message as `message`. An enum writes its value's name, or its number if the schema names none, a map field `<field>.<key>` in key order, and bytes their raw bytes, or base64 in a field of JSON text when they aren't UTF-8. A field left at its default writes nothing, unless the schema tracks its presence. In a field of JSON text an `int64` or `uint64` is a string, as protobuf's JSON mapping writes one.

## HTTP messages

`http` writes a request's `method`, `path` and `version`, a response's `version`, `status` and `reason`, and each header as `headers.<name>` with the name in lower case. A method may hold a `-`, as `M-SEARCH` does, and a reason keeps the bytes past ASCII the server sent.

- The body is `Parsed::Body`, bounded by `Content-Length` or else the input's end, with its `format` from `Content-Type`: `ndjson` for JSON, `xml`, `csv`, `yaml`, `toml`, `msgpack` or `protobuf`. An empty one is `Done`.
- A length past the input is `Malformed`. A `1xx`, `204` or `304` response has no body, so its length is ignored and any byte after the head is `Malformed`.
- A response to `HEAD`, or a capture cut short, reads under `incomplete_body`, which hands on what is there.
- A chunked body writes `chunked` = `true` and the parser returns `Done`, because chunks aren't one span.
- More than 128 headers is `Limit`.
- `headers` reads a block closed by a blank line or the end of the input, and enforces no `Content-Length`. Bytes after the blank line go on as the body. A folded header line is `Malformed`.

## OTLP protobuf

OTLP is the OpenTelemetry protocol for sending logs, metrics and traces, and grippo reads its logs. `otlp_protobuf` framing is the protobuf twin of [`otlp_json`](parse.md#framing). With `format-otlp`, `Protobuf::otlp(message)` reads an OTLP logs message, a `LogRecord`, `Resource` or `InstrumentationScope`, by the schema built in. The schema is the opentelemetry-proto common, resource and logs files, compiled by protox into a set checked into the crate.

- It writes OTLP/JSON's names and values, so a record reads as `ndjson` reads its JSON form, `Infinity` and `-Infinity` included.
- `traceId` and `spanId` are in lower-case hex, every other bytes value such as `bytesValue` is in base64, `body.stringValue` is text, and `severityNumber` is its number.
- No value is borrowed from the input, the body included, because prost-reflect decodes into owned values.
- A zero value writes nothing unless the schema tracks presence. A set `oneof`, `optional` or message field is written at zero, so `intValue: 0` writes `0`.
