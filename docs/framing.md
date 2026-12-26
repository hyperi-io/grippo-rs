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

To split a socket, a file read in chunks or an HTTP body, see [framing a byte stream](framing-streams.md).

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

[OTLP](formats-data-reference.md#otlp-protobuf) resources and scopes make no frames, so `max_records` doesn't count them. `max_groups` bounds them together at 1,000,000 an export by default, set by `FramingPlan::with_max_groups` or a config's `framing_max_groups`. An export with more is `FrameError::TooManyGroups`.

`otlp_protobuf` counts records, resources and scopes from the wire with prost's own key and varint readers before it decodes anything, skipping unknown fields and well-formed groups. An export the count can't read whole is `FrameError::Malformed` and is never decoded. That covers a group whose end tag doesn't match and a schema field of the wrong wire type. Every known field is then checked against the schema, and each record's bytes are lent as the sender wrote them.

The `resource` and `scope` bytes are the sender's too, so two that hold the same fields can differ in field order, a field written twice or an explicit zero. Decode and encode them before you compare, hash or merge them. Unknown groups in the envelope (`LogsData`, `ResourceLogs`, `ScopeLogs`) nest at most 64 deep. Inside a resource, scope or record, prost's recursion limit of 100 governs.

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
- stdout and stderr join apart. A line names its stream apart from whether it can join: a `cri` line by its second word, a `json_file` record by its `stream` string. Values other than `log` and `stream` are read by their brackets and quotes alone, so a record with `"time":nul` still joins.
- The tag field is read as the `cri` parser reads it. A line with no space after it, or in neither format, isn't a piece. It goes on as it came, after the lines held on its stream, or on both when it names none, which it releases first, earliest first.
- A line that would pass `max_bytes` with its tags, or 64 tags, is released as it stands and is still a piece, so `cri` gives it `partial` true. The piece that didn't fit starts the next line. A first piece with more than 64 tags goes on alone, so what a stream holds is bounded by `max_bytes` whatever the tags are. A piece longer than `max_bytes` is a line alone. `max_bytes` and `timeout_ms` are each at least 1.
- No message byte is dropped, an empty line is dropped, and no line moves ahead of another on its stream. Order holds per stream, not across stdout and stderr: a line held on one stream can come out after later lines of the other.
- A line waits `timeout_ms` for its next piece. `plan.flush` releases it, and so does the next line of either stream, which releases every line that has waited out its timeout first, the earlier one first. Checking for expired lines allocates nothing, and releasing a line builds its record, which can allocate once. `plan.finish` releases a `P` line that never got its `F`.

See [the parse chain](parse.md#framing) for framing in front of a parser.
