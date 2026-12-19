# Framing

Framers split a byte stream into records, join the pieces of a container log line and take the records out of a JSON document. They sit behind the `framing` feature.

`FramingPlan::new(config)` builds a plan from a `FramingConfig`, loaded from YAML or JSON. A parse plan holds one under its [`framing` key](parse.md#framing). Either runs `plan.frame` per input, `plan.flush` on a timer and `plan.finish` at the end of a stream, after which the `FrameState` starts a new one.

The `framing` feature adds these `kind`s, each framing its own input:

| `kind` | Each input | Source |
| --- | --- | --- |
| `stream` | The next bytes of a stream, cut wherever a read ended | `crates/grippo/src/sub/framing/frame/stream.rs` |
| `container` | One whole container log line or more | `crates/grippo/src/sub/framing/frame/container.rs` |
| `json_pointer` | One JSON document | `crates/grippo/src/sub/framing/frame/json.rs` |

```rust
use std::time::Instant;
use grippo::framing::{FrameState, FramingConfig, FramingPlan};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config: FramingConfig = serde_saphyr::from_str("{kind: stream, split: octet_counted}")?;
    let plan = FramingPlan::new(config)?;
    let mut state = FrameState::default();
    let mut records = Vec::new();
    for read in [&b"15 <13>hello w"[..], b"orld<14>bye\n"] {
        plan.frame(read, &mut state, Instant::now(), &mut records)?;
    }
    // records: "<13>hello world", "<14>bye"
    Ok(())
}
```

`new` fails with a `FramingConfigError` for a multi-line `start` regex that doesn't build or a `max_bytes`, `max_lines` or `timeout_ms` set to 0. In a parse plan the same config goes under `framing:`, `plan.framing()` returns the `FramingPlan` it built, and `ParsePlan::frame`, `flush` and `finish` call it.

## JSON documents

`{kind: json_pointer, pointer: /items}` frames `{"items": [...], "next": "k"}` as one record an element, each a slice of the input. `pointer` is RFC 6901: `/data/items` steps through members, `/items/0` takes a position, `~1` reads as `/` and `~0` as `~`, and `""` is the whole document.

- Any value at the pointer other than an array or `null` is one record.
- A pointer that reaches nothing, or `null`, gives no records, as a paged API's last page often does.
- `require_array: true` fails both with `FrameError::Malformed`, along with any value that isn't an array, for a document that must hold its records there.
- A document cut short, with text after it, or broken on the pointer's path, is `FrameError::Malformed`.
- A pointer that isn't RFC 6901 fails when the config loads.

## Caps

A plan that frames a whole document takes at most `max_records` records from one input: 1,000,000 by default, or what `FramingPlan::with_max_records` sets. A parse plan takes the cap from its config's `framing_max_records`. A document with more is `FrameError::TooMany` at the first record past the cap, and none of it is out.

The whole-document kinds are `json_pointer` and the `json_array`, `otlp_json` and `otlp_protobuf` kinds a [parse plan](parse.md#framing) adds. A `stream` or `container` plan doesn't count records, and `max_bytes` bounds each of its records. Each element makes a 48-byte frame on a 64-bit target, so `[0,0,...]` grows to about 24 times its size.

[OTLP](formats.md#otlp-protobuf) resources and scopes make no frames, so `max_records` doesn't count them. `max_groups` bounds them together at 1,000,000 an export by default, set by `FramingPlan::with_max_groups` or a config's `framing_max_groups`. An export with more is `FrameError::TooManyGroups`.

`otlp_protobuf` counts records, resources and scopes from the wire with prost's own key and varint readers before it decodes anything, skipping unknown fields and well-formed groups. An export the count can't read whole is `FrameError::Malformed` and is never decoded. That covers a group whose end tag doesn't match and a schema field of the wrong wire type. Unknown groups in the envelope (`LogsData`, `ResourceLogs`, `ScopeLogs`) nest at most 64 deep. Inside a resource, scope or record, prost's recursion limit of 100 governs.

## Streams

`{kind: stream, split: lf, max_bytes: 1048576}` splits a TCP connection, a file read in chunks or an HTTP body. A record an input holds whole is a slice of it. One cut across inputs is held until its end arrives.

`plan.finish` ends the stream. A frame the end cuts short is dropped and `finish` returns `FrameError::Truncated` with the bytes it had. The last column says what each split leaves:

| `split` | A record ends | At the end |
| --- | --- | --- |
| `lf` (default) | At `\n`, with each `\r` before it dropped | The held line is a record |
| `octet_counted` | RFC 6587 `<length> <record>`, mixed with LF lines | A counted frame is dropped |
| `nul` | At a NUL, as GELF goes over TCP | The held bytes are a record |
| `json_concat` | Where a JSON value closes, with no parse | A number or literal is a record |
| `json_seq` | RFC 7464: RS (0x1E) before each value | Dropped, as RFC 7464 asks |
| `msgpack` | `MessagePack` values back to back | A value cut short is dropped |
| `json_array` | One top-level JSON array, an element a record | The open element is dropped |

- `lf`: the end of the stream ends the held line as if an `\n` followed it, and none is left if nothing is. `carriage_returns: keep` leaves the `\r` before an `\n`. An empty line is no record, and a NUL is a byte of the line.
- `octet_counted` is RFC 6587, as RFC 5425 sends syslog over TLS. Only a count that starts with 1 to 9, then digits, a space and `<` is counted, so `200 OK` is an LF line. At the end a line is a record as `lf` reads one.
- `nul`: the end of the stream ends the held bytes as if a NUL followed. `\n` is a byte of the frame.
- `json_concat` finds where a value closes by brackets and quotes. At the end anything but a number or literal is dropped.
- `msgpack` needs the `format-msgpack` feature as well as `framing`. It is what the Fluent forward protocol sends. A value cut short makes `finish` return `FrameError::Truncated`, as the line above says.
- `json_array`: the `[`, `]`, whitespace and commas are consumed. The elements before an open array's last one are already out. `Scanner` reports a `Cut` for the missing `]`. So `[123456` at a cap of 4 is an `Oversize` of 6 with `cut: true`, then a `Cut` of 0. A stream with no `[`, empty or whitespace only, opened no array, so `finish` is `Ok`.

## Record size

A record over `max_bytes` (at least 1) is a `FrameError::TooLong` naming its length in the stream, a counted frame's header and a line's `\n` included. It is reported once, where it ends: at its `\n` or other delimiter, at the end of its count or JSON value, or at the end of the stream. The length is every byte the frame took, counted as it is dropped with none held, and a counted frame's is its header and its count.

Neither the length nor any other part of an error depends on how the stream is read. A `FrameError::Malformed` offset counts from the start of the stream. The framer frames the records on both sides, and the call returns the input's first error. `plan.finish` returns the end's.

`keep_head: N` (default 0, at most `max_bytes`) is the dead-letter option. The scanner copies the first N bytes of an oversize frame as it skips it (a counted frame's after its header) and reports them as the event's `head`. A receiver can write an oversize line to its dead-letter file as that head. The copy is bounded by N and made only when the option is on, so the default path holds nothing. A head is the same at any read size: a counted frame waits for its first N bytes before it is skipped, and one the stream ends inside has the bytes there are.

A count is not trusted past `max_frame_bytes` (16 MiB, read as at least `max_bytes`). One between `max_bytes` and that is skipped whole, and one over it is an LF line: the bytes from the count to the next `\n` are a record, or oversize, and counting resumes after it. A count of 20 digits on a syslog port can't swallow the stream.

## Byte order marks and encodings

A UTF-8 byte order mark (EF BB BF) at the start of the stream is dropped, as PowerShell 5.1 and other Windows tools write one. One anywhere else is text, and `strip_bom: false` keeps it under the default UTF-8 reading. The `json_array` framing and the NDJSON parser drop one at the start of their input too.

`encoding: utf16le`, `utf16be` or `bom` decodes the stream to UTF-8 before the split, for PowerShell 5.1's UTF-16 output. `bom` reads what a mark at the start names, UTF-8 with none. The decoder drops a mark that matches the encoding, whatever `strip_bom` says. Records are then owned, offsets count the UTF-8 text, and `Scanner` and `Writer` stay UTF-8 only.

- `octet_counted` with another encoding than UTF-8 is `FramingConfigError::OctetCountedEncoding`, because a count is of the bytes on the wire and the stream is decoded before it is read.
- `msgpack` with one is `FramingConfigError::MsgpackEncoding`, because decoding would change its bytes.

## JSON and MessagePack splits

The JSON splits read structure only, so the parser that runs next rejects a malformed record. A byte no value starts with is an error and is skipped. In `json_seq`, a text an RS cuts short, or a number with no whitespace after it, is an error, and the framer skips to the next RS (RFC 7464 Section 2.3).

`json_array` is for a large API response read a piece at a time. Bytes before the `[` are malformed and the rest of the stream is dropped. Bytes after the `]`, a missing comma and a stray comma are malformed too, and in the last two the elements go on. An element over `max_bytes` is oversize and passes unheld.

`FrameError::Truncated` comes from the plan's `StreamFrame::Cut` and from an `Oversize` with `cut: true`, the one event for a frame the end of input also truncated. An open `json_array` is always `Truncated`, even when its last element was `TooLong`. `finish` releases the records it holds, then returns it with the length `TooLong` would give. An LF or NUL line and a `json_concat` number end at the end of input, so an oversize one there is `TooLong`.

`msgpack` reads structure, as the JSON splits do. A value ends where its markers and lengths say, read through the `rmp` crate with the bodies skipped. A string isn't checked as UTF-8, an extension of any type is a value, and the parser that runs next judges what each holds. A Fluent forward message, in Message, Forward or PackedForward mode, is one top-level value, so each is a record.

- The reserved marker 0xc1, nesting past `max_depth` containers (64 by default, the root counted) and a value of more than `max_values` values are `FrameError::Malformed`. No byte says where the next value starts, so the rest of the stream is dropped, and the receiver should close the connection.
- `max_values` counts the value itself and every item of every array and map in it, each array or map counting its items as its header is read. A header that declares 4 billion items is rejected before they arrive. It is off by default, so `max_bytes` bounds a value. Past 64 levels the scanner holds 8 bytes for each level a stream has opened, and the `msgpack` parser still reads 64, so a deeper record the framer lets through is a `Limit` there. The default walk checks neither, so a stream that sets either is scanned by a second walk.
- A UTF-8 byte order mark isn't looked for, because 0xef is a value.
- A value over `max_bytes` is `FrameError::TooLong` and passes unheld, its length every byte it took, whatever the read size.

## Scanner and Writer

`Scanner` and `Writer` in `grippo::framing` run the stream splits for an app that owns its socket or file, with no `FramingPlan`. They are sync, and the `tokio` feature adds a codec and async `frames` and `write_frames` in `grippo::framing::tokio`.

| Item | What it is |
| --- | --- |
| `Scanner` | Sans-IO (never reads a socket) over the app's buffer |
| `Writer` | The mirror: frames a record for the split |
| `StreamFrame<B>` | One item of a framed stream |
| `frames(reader, &config)` | An iterator of frames over any `BufRead` |
| `write_frames(writer, &config, records)` | Frames each record over any `Write` |

`Scanner::each(&buf, eof, f)` gives `f` every frame the buffer holds and returns the bytes to drop, and `next` takes one `ScanStep` a call. `Writer::frame(record, &mut out)` appends a record framed for the split, and `finish(&mut out)` closes a JSON array. A `StreamFrame` is `Record(B)`, `Oversize { len, cut, head }`, `Malformed { offset, reason }` or `Cut { len }`. `frames` yields `io::Result<StreamFrame<Vec<u8>>>`, where a read error is an item and a second of the same kind in a row ends the stream. `write_frames` also closes the stream and flushes.

Use `each` unless you need a step at a time. It runs LF and NUL lines through one scan of the buffer with the scanner's state in locals, which costs less per frame than a call to `next` each. Drop the bytes it returns, read more onto the end of the buffer, and call again. Pass `eof` once the input has ended.

```rust
use grippo::framing::{Scanner, StreamConfig, StreamFrame};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut scanner = Scanner::new(&StreamConfig::default());
    let mut buf = b"a\nb\r\nc".to_vec();
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let used = scanner.each(&buf, false, |frame| {
        if let StreamFrame::Record(line) = frame {
            lines.push(line.to_vec()); // "a", then "b"
        }
    });
    buf.drain(..used); // "c" waits for the rest of its line
    assert_eq!(lines, [b"a".to_vec(), b"b".to_vec()]);
    Ok(())
}
```

`next` returns one `ScanStep`:

| `ScanStep` | Means |
| --- | --- |
| `Record { consume, record }` | One record at `record`, a range of the buffer |
| `Oversize { consume, len, cut, head }` | A frame over `max_bytes`, reported once, where it ends |
| `Malformed { consume, offset, reason }` | What a JSON or `MessagePack` split couldn't read |
| `Skip { consume }` | Bytes with nothing to report |
| `Cut { len }` | The end of input cut a frame short |
| `Need` | No frame ends in the buffer yet |

- `Malformed`: `offset` is a stream offset.
- `Skip` is blank lines, whitespace, junk already reported and the rest of an oversize frame.
- `Cut` is the end of input inside a counted frame, a JSON or `MessagePack` value, a sequence text or an open array. Drop the buffer after it.
- `Oversize`: `len` is as `FrameError::TooLong` gives it. `cut` says the end of input truncated the frame too, because it came before the frame's own end, and only an open array's `Cut` follows it. The frame's bytes are dropped as they arrive. `head` is the first `keep_head` of them, or `None` with the default 0.
- An open array always gets a `Cut`, and a stream with no `[` gets none. Its `len` is the bytes of the unfinished element that no earlier event reported. The array's own `[`, commas and the whitespace between elements never count. The unfinished element's bytes count in full, nested punctuation included.

The buffer never holds more than one frame's start: `max_bytes` and a counted frame's header. `consumed()` is the stream offset of the buffer's front, `partial_len()` the bytes the last `Need` left, and `discarding()` is true while an oversize frame, reported when it ends, is dropped.

`Writer` refuses a record a scanner with the same config wouldn't read back as itself, and writes nothing for it. `WriteError` names why: empty, its own delimiter, a trailing `\r` under `strip`, octet-counted without `<`, not one JSON or `MessagePack` value, over `max_bytes`, or a first record opening with a byte order mark.

## tokio

`grippo::framing::tokio::frames(socket, &config)`, or `FramedRead::new(socket, StreamCodec::new(&config))`, is a `Stream` of `io::Result<StreamFrame<Bytes>>`. `decode` finds every frame a read holds in one pass and hands them out one a call, each a `Bytes` slice of the read with no copy for the default UTF-8 reading. A stream that sets `encoding` is decoded first, so its frames are slices of the decoded text until `bom` settles on UTF-8. tokio-util gives backpressure and a frame that survives a cancelled `select!` branch.

An oversize, malformed or cut frame is an item, never an error, because one decoder error ends a `FramedRead`. tokio-util's own `LinesCodec` and `LengthDelimitedCodec` return an error for an oversize frame, which is wrong for a receiver that runs for months. The only error the stream yields is the socket's.

`FramedWrite::new(socket, StreamCodec::new(&config))` is a `Sink` of `&[u8]` or `Bytes` records. A JSON array's `]` goes out with `sink.send(Finish)` before the sink closes, and `grippo::framing::tokio::write_frames` sends it for you.

Parse or scrub each record as it comes, because grippo's parsers are sync and take `&[u8]`. tokio makes a task yield only after a budget of socket reads, and one read can hold many frames, so call `tokio::task::coop::consume_budget().await` once a record. To batch, use `ready_chunks` or `chunks_timeout` from a stream utility crate, and send the batch to your pool. For a big record, see [`grippo::tokio::sized`](async.md#on-a-tokio-worker).

## Container log lines

`{kind: container, format: cri, max_bytes: 1048576, timeout_ms: 1000}` joins the pieces a runtime split a long line into, so `cri` or `ndjson` reads the joined line as a whole one. A whole line, or one not in the format, goes on as it came, borrowed.

| `format` | A piece | The joined line |
| --- | --- | --- |
| `cri` (default) | `<time> <stream> P[:tag...] <message>` | The first time and stream, `F`, all tags, messages joined |
| `json_file` | An object whose `log` has no trailing `\n` | The first piece's object, its `log` joined |

- A `cri` line has the tags of every piece as they wrote them, empty ones and repeats included. A line released before its `F`, by a timeout, a bound or the end of the stream, keeps `P` and the tags it holds. A line released alone is the line that came in.
- stdout and stderr join apart. A line names its stream apart from whether it can join: a `cri` line by its second word, a `json_file` record by its `stream` string.
- The tag field is read as the `cri` parser reads it. A line with no space after it, or in neither format, isn't a piece. It goes on as it came, after the lines held on its stream, or on both when it names none, which it releases first, earliest first.
- A line that would pass `max_bytes` with its tags, or 64 tags, is released as it stands and is still a piece, so `cri` gives it `partial` true. The piece that didn't fit starts the next line. A first piece with more than 64 tags goes on alone, so what a stream holds is bounded by `max_bytes` whatever the tags are. A piece longer than `max_bytes` is a line alone. `max_bytes` and `timeout_ms` are each at least 1.
- No message byte is dropped, an empty line is dropped, and no line moves ahead of another on its stream. Order holds per stream, not across stdout and stderr: a line held on one stream can come out after later lines of the other.
- A line waits `timeout_ms` for its next piece. `plan.flush` releases it, and so does the next line of either stream, which releases every line that has waited out its timeout first, the earlier one first. Checking for expired lines allocates nothing, and releasing a line builds its record, which can allocate once. `plan.finish` releases a `P` line that never got its `F`.

See [the parse chain](parse.md#framing) for framing in front of a parser.
