# Decoders

A decoder is a [parser](parse.md#a-parser) for bytes wrapped in an encoding: base64, hex, a compressed stream, UTF-16 or a code page. Name one as a hop of a chain.

## Decoding layers

A decoder writes no field and hands the bytes it decoded to the next hop. These chains decode:

| Chain | What runs |
| --- | --- |
| `ndjson > field("payload"):base64 > gzip > ndjson` | JSON, then `payload` as base64, then gzip, then JSON |
| `ndjson > field("blob"):hex > ndjson` | JSON, then `blob`'s hex digits as JSON |
| `auto*` | Detects gzip, zstd and framed snappy, then their output |

`decode::Decoder` is the parser, built from a `decode::Codec`. Each codec family sits behind its own feature, off by default ([the decoding features](feature-flags.md)), and `Formats::stock()` registers the ones a build has:

| Name | Reads | Found by `auto` |
| --- | --- | --- |
| `base64`, `base64url` | RFC 4648 base64, standard or URL alphabet | no |
| `hex` | Hex digits, either case, two to a byte | no |
| `gzip` | RFC 1952 | yes |
| `zlib` | RFC 1950 | no: its two-byte header can be plain text (`x^`) |
| `zstd` | RFC 8878 frames, back to back | yes |
| `snappy`, `snappy_raw` | The snappy framing format, or one raw block | `snappy` only |

`gzip` decodes members back to back as one. `base64` and `base64url` take padding as optional and reject bits left over in the last symbol.

base64 rejects whitespace. `Codec::Base64 { url_safe: false, skip_whitespace: true }` reads line-wrapped text, registered under a name of its own: `Decoder::new(codec).named("base64:wrapped")`, or settings `base64:wrapped: { skip_whitespace: true }`. Skipping whitespace reads a byte at a time, where the strict codec goes a vector at a time.

- Every decoder stops at its cap, `parse::DECODE_MAX_BYTES` (16 MiB) unless built `with_max_bytes(n)` or given `max_bytes` in its settings.
- A stream that decodes past the cap is `ParseError::Limit` and the hop falls back. zstd's window is held to the power of two at or above the cap, and a raw snappy block's stated length is checked before any room is taken.
- Fields below a decode can't borrow from the record, so each is copied out once, as a value its parser had to unescape is.
- Decoded bytes add to both budgets, the chain's and the one body detection holds ([Bounds](parse-reference.md#bounds)), 8 x the levels left x their length. So a payload that decodes to many times the line doesn't end the record `Truncated`. Inside a detection they add to the detection budget alone. The cap bounds it.
- A decode hop counts against `max_depth` (4) like any other: `ndjson > field("payload"):base64 > gzip > ndjson` uses all four.
- `ParseOutcome::rest()` is `None` for a miss inside decoded bytes, which are no range of the record.
- In a layered record a decoder adds no key, so `payload.user` reads the decoded JSON's `user` ([layers](record-layers.md#layers)). Writing back through a decoder is `Malformed`, because it would need the bytes encoded again.

base64 and hex are grippo's own, after Mula and Lemire's AVX2 base64 decoder (the one simdutf ships). They run SSSE3 and AVX2 on x86_64, picked at run time, NEON on aarch64, and a table loop on every other CPU. gzip and zlib run on flate2 with the zlib-rs backend, zstd on the C libzstd, and snappy on snap.

## Text decoders

Text in UTF-16 or a legacy code page reads as UTF-8 through `decode::Codec::Text(Charset)`. The control characters rsyslog escaped come back through `Codec::Rsyslog`. `auto` finds neither.

| Name | Reads |
| --- | --- |
| `utf8`, `utf16le`, `utf16be` | The charset, written as UTF-8 |
| `charset:windows-1252`, `charset:<label>` | A WHATWG code page, by its lower-case label |
| `rsyslog` | A prefix and three octal digits back to a byte |

- A byte order mark that names the charset is dropped, and `rsyslog` reads `#011` as a tab.
- A bad byte reads as U+FFFD and the text around it still decodes, so a lone UTF-16 surrogate can't hide what follows it from a scrubber.
- `charset::Charset::for_label` finds a charset by its WHATWG label.
- `charset::Transcoder` reads a stream a chunk at a time, holding half a character across reads. `charset::OnMalformed::Reject` stops at the first bad sequence and names where it starts.
- rsyslog writes a prefix and three octal digits for each byte below 0x20, `#` unless `parser.controlCharacterEscapePrefix` says otherwise. `Escaped::ControlsAndHigh` also reads the bytes from 0x80 that `escape8BitCharactersOnReceive` writes: `#303#251` is an e acute.
- Any other `#` and digits stay as written, and so does the C-style form (`\t`, `\x1b`). A literal `#011` in the original text reads as a tab, because rsyslog doesn't escape its own prefix.
- A PowerShell `-EncodedCommand` payload is `base64 > utf16le`. Decode it, then [scrub the script](scrub.md#encoded-command-lines).
