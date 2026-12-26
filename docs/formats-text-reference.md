# Text and field formats: reference

Dissect, key=value, logfmt, query strings, Prometheus text and CSV, as grippo's [stock parsers](formats.md#the-parsers) read them.

## Dissect

`dissect` reads fields between fixed delimiters, with skip, right padding, append and reference pairs (`%{*k}` names a field, `%{&k}` fills it), from `DissectConfig`. Append order (`/n`) is rejected.

`format::access::nginx` and `apache` turn a web server's log format string into a dissect parser. nginx's `$name` and `${name}` are one field. Apache's `%t` is the time between the brackets Apache writes, `%%` is a `%`, and a directive it doesn't translate is an `AccessError`. In a quoted field a `\"` is part of the value, which keeps its escapes as written: `"%{User-Agent}i" %>s` reads `"curl/8 (say \"hi\")" 200` as `curl/8 (say \"hi\")` and `200`. A `%t` with a condition, such as `%200t`, is rejected, because it writes no brackets when the condition isn't met. So is an nginx format holding a literal `%{`, which dissect reads as a key.

## Key=value lines

`kv` reads each pair where it sits and skips what isn't one, though an unclosed quote fails the line. These settings change that:

| Setting | Default | What it does |
| --- | --- | --- |
| `extra_quotes` | - | More quote characters, each closed by itself: `'` beside `"` |
| `reading` | `pairs` | `line` reads whole, `elasticsearch` as that processor does |
| `whitespace` | `lenient` | `strict`, under `line`: a value starts at the separator |
| `escapes` | `basic` | Under `line`, the backslash escapes quoted text undoes |
| `trim_cr` | `false` | Drops the `\r`s that end the record before it reads |
| `pair_pattern` | - | A regex between pairs, in place of `pair` |
| `separator_pattern` | - | A regex for the key-value separator |
| `next_key` | `false` | A delimiter counts only before a key and separator |
| `escape` | - | A delimiter after an odd run of this byte doesn't count |
| `strip_brackets` | `false` | Under `elasticsearch`, takes brackets and quotes off a value |

- `KvConfig` also sets the quotes and the delimiters, one byte or several such as `::`, and `standalone` reads a bare key as `true`.
- Under `reading: line`, a line that isn't pairs is `ParseError::Malformed` with nothing written. With `whitespace: strict` and `standalone: true`, `a= 1` gives `a` empty and `1` = `true`.
- Under `pairs`, quoted text undoes `\\` and an escaped quote and keeps any other backslash, so `user="ACME\bob"` gives `ACME\bob`.
- `escapes` is `basic` for `\n`, `\\` and `\"`, or `go` for what Go's `strconv.Quote` writes, as [logfmt](#logfmt) reads it. `go` under `pairs` fails `Kv::from_config` with `KvConfigError::EscapesReading`.
- `trim_cr` suits a line split at `\n` that leaves the `\r`s: `user=svc result=ok\r` gives `result` = `ok`, and `a="x"\r` reads the quoted value. The whitespace pair takes every `\r` as a delimiter already, and plain text under `line` loses it as `str::trim` does.
- `pair_pattern` takes a pattern such as `,\s*`. It needs `format-kv-patterns`.
- `separator_pattern` runs a key to its first match, and a pair delimiter before that leaves the key no value. It needs `format-kv-patterns`.
- `next_key` counts a delimiter only where a key and its separator follow it, the key bytes that can't start either delimiter. With pair `P` and separator `=` it reads as `P(?=[^p=]+=)`, `p` the first byte of `P`. So `, ` splits Dovecot's `user=a, b, rip=1` at the second comma only. The pair delimiter's matches must all be one length, and it needs `format-kv-patterns`.
- `escape` set to `\` with `pair` `,` keeps RFC 4514's `CN=Smith\, John` whole. `\\,` is an escaped backslash and then a delimiter, which the lookbehind `(?<!\\),` gets wrong. It needs `format-kv-patterns`.

Under `pairs`, delimiters match between quote bytes on the linear-time regex [tiers](strmatch.md#tiers), and one that is escaped or fails `next_key` is tried again a byte on, as a lookaround regex would. A record's searches may do 64 times its length in logical work, plus a constant per search for vectorised read-ahead, and past that it fails with `ParseError::Limit`. Lookaround or a backreference is `KvConfigError::Backtracking`, and a pattern that can match no bytes is `KvConfigError::EmptyMatch`. `grippo::parse::EditSink` trims, unbrackets, filters and prefixes the fields any parser writes.

## The key=value line reading

`reading: line` takes no `pair_pattern`, `separator_pattern`, `next_key` or `escape`: each is `KvConfigError::PatternReading`.

- Keys quote as values do. A closing quote counts only before the next delimiter or spaces and tabs to the end, else the text reads plain, quotes kept: `a="open` gives `"open`.
- Inside quotes the `escapes` set is undone. Any other backslash stays.
- Plain text runs to the next delimiter, trimmed as `str::trim` trims. With `standalone` off a key runs to the next separator: `a b=1` gives `a b` = `1`.
- `pair` unset is one space, which takes a run of spaces. One that starts with a space, such as ` | `, matches as written, and any other takes the spaces before it.
- A bare key is `true` only where the line gives it no value, written once after the values: with `standalone`, `Cc Cc="bob"` gives `Cc` = `bob`.
- Input that isn't UTF-8 reads with U+FFFD for each broken sequence, every value copied.

A `KvConfig` with `reading: KvReading::Line`, `extra_quotes: "'"` and `standalone: true` reads `a='x y' b=2 flag` as `a` = `x y`, `b` = `2`, `flag` = `true`.

`Kv::pairs(line)` returns the keys and values `parse` writes under the same settings, in the order it writes them, for a caller with no sink. Quotes and escapes are undone, and a bare key under `standalone` has the value `true`.

`Kv::write_into(fields, &mut out)` is the reader's inverse. It appends `name=value` pairs, joined by the pair delimiter, using the same `KvConfig`.

- A value is quoted where it would otherwise split or trim: it holds a delimiter, the separator, a quote or whitespace, or it is empty.
- The record is read back before it is kept. A key that is empty or holds a delimiter, or a value the line reading can't quote (not UTF-8), gives `KvWriteError::Unreadable` with `out` as it was.
- Its `field` is one that doesn't read back, the first the check reached, and an earlier field can differ too.
- A bare key is never written: a flag goes out as `flag=true`.

## The Elasticsearch key=value reading

`reading: elasticsearch` splits a line as the Elasticsearch `kv` processor does, so a pipeline ported from it gives the same fields. `pair` is its `field_split` and `separator` its `value_split`, as literal text. Where the processor's setting is a regex, `pair_pattern` and `separator_pattern` take it. One of `pair` and `pair_pattern` must be set.

- The line splits on `pair`, and each part once on its first `separator`: `a=b=c` gives `a` = `b=c`. A match at the start leaves an empty first part, a line with none is one part, and the empty parts at the end are dropped, as Java's `String.split` has it.
- A part with no separator, an empty part before another, and an empty line are `ParseError::Malformed` with nothing written, where the processor fails the document. `,` and `,,` give no pairs and are no match.
- There are no quotes, escapes or bare keys: `a="x,y"` with `,` fails at `y"`. `standalone`, `quote`, `extra_quotes`, `whitespace: strict`, `escapes: go`, `next_key` and `escape` fail `Kv::from_config` with `KvConfigError::ElasticsearchReading`, `PatternReading` for the last two, or the error the setting has under `pairs`.
- A key is written as it stands, so `a.b` is the field path `a.b`, and a pair with an empty key writes nothing. The processor fails a kept empty key, and a pair that `include_keys` drops never gets that far.
- A value is text as written, with nothing trimmed. A line that isn't UTF-8 reads with U+FFFD for each broken sequence.
- `Kv::write_into` and `escape_value` write no quotes here and reject a value that holds `pair`. A record is written with the literal `pair` and `separator`, and rejected where the patterns don't read it back.

`pair_pattern` and `separator_pattern` are read as Java reads a regex: `\s`, `\w` and `\d` are ASCII, and `(?i)` folds ASCII only. They need `format-kv-patterns`, and a pipeline's pair delimiter such as `, (?=[^,=]+=)` or `(?<!\\),` runs as written:

- Lookbehinds go at the start and lookaheads at the end. Lookaround anywhere else, an anchor, a backreference, or a `|` beside lookaround is `KvConfigError::ElasticsearchPattern`.
- A lookbehind needs a longest match. A lookahead after a match of several lengths, such as `\s+(?=\w+=)`, must be the one positive lookahead, because Java takes a shorter match when a lookahead fails.
- A candidate that fails its lookaround is skipped and the search goes on a character later, as Java's `find` does. A lookbehind or lookahead reads no further than the part a `value_split` splits.
- A record's searches may read 64 times its length, as under `pairs`, and past that it fails with `ParseError::Limit`.

`grippo::parse::EditSink` takes the processor's other options:

| Processor | `FieldEdits` |
| --- | --- |
| `trim_key`, `trim_value` | the same |
| `include_keys`, `exclude_keys` | `include`, `exclude` |
| `prefix` | `prefix` |
| `strip_brackets` | `KvConfig::strip_brackets`, set on the reading |

A key is trimmed, kept or dropped, then prefixed, in the processor's order. It puts `trim_key` and `trim_value` in a regex character class, where `]`, `\` and `^` mean what they do there, and `FieldEdits` trims each character as itself.

`KvConfig::strip_brackets` is the processor's: a value loses a leading `(`, `[`, `<`, `"` or `'` and a trailing `]`, `)`, `>`, `"` or `'`, each alone, before `trim_value` trims it. So `(x`, `x)` and `"x"` give `x`, `{x}` stays, and `a]` followed by a final line break loses the `]` and keeps the break, as Java's `$` has it. It reads under `elasticsearch` only, and any other reading rejects it with `KvConfigError::StripBracketsReading`. `FieldEdits::strip_brackets` is another rule, which `EditSink` applies to any parser: one matching pair of `()`, `[]`, `{}` or `<>` after the trim. `target_field` and `ignore_missing` belong to the pipeline.

## logfmt

`Kv::logfmt()` reads a line as logfmt, the `key=value` pairs Go's `slog` text handler and logfmt libraries write. It is `KvConfig::logfmt()` under [the line reading](#the-keyvalue-line-reading), with `whitespace: strict`, because a logfmt writer puts nothing around the `=`:

- `level=info msg="hello world"` gives `level` = `info` and `msg` = `hello world`.
- Inside quotes the escapes Go's `strconv.Quote` writes are undone: `\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, a byte as `\xNN` and a character as `\uNNNN` or `\UNNNNNNNN`. `\x` bytes that aren't UTF-8, and a `\u` or `\U` that names no character, read as U+FFFD. Any other backslash stays, and so does an escape short of its hex digits.
- `'` quotes as `"` does, so `a='x y'` gives `x y`.
- A bare key is `true` unless the line gives it a value: `debug level=warn` gives `debug` = `true`.
- `a=` and `a=""` give `a` empty, and so does `a= b=2` before `b`, where a lenient reading would give `a` the value `b=2`. A key written twice is a list.
- A blank line is `ParseError::Malformed`.

## Query strings

`query` reads `application/x-www-form-urlencoded`, a URL's query or a form body, as the WHATWG URL standard does. `uri > field("query"):query` reads a URL's query pairs as `query.<name>`.

- Pairs split on `&`, a pair on its first `=`: `a=b=c` gives `a` = `b=c`, and `flag` gives `flag` empty.
- Names and values are percent-decoded with `uri::percent`: `+` is a space, a `%` without two hex digits stays as written, and bytes that aren't UTF-8 are U+FFFD.
- A name written twice is a list: `tag=a&tag=b`. A pair with an empty name writes nothing, and an input with no pair is `NoMatch`.
- A value with nothing to decode is borrowed from the input.
- The line ends that close the input are dropped, where the standard keeps them: `a=x\r\n` gives `a` = `x`.

## Prometheus text

`prometheus` reads one line of the Prometheus text exposition format, or of OpenMetrics text where that is a superset of it.

- A sample writes `name`, `labels.<label>`, `value` (hinted `Float`) and `timestamp`, hinted `Int` or `Float` by how it is written: `http_requests_total{code="200"} 1027 1395066363000`. The hint gives no unit: Prometheus text counts milliseconds and OpenMetrics seconds, whole or not.
- A label value has `\\`, `\"` and `\n` undone, and is borrowed when it has none. A metric or label name may be quoted, as for a UTF-8 name: `{"my.metric", "my.label"="x"} 1`.
- An OpenMetrics exemplar after ` # ` writes `exemplar.labels.<label>`, `exemplar.value` and `exemplar.timestamp`.
- `# HELP`, `# TYPE` and `# UNIT` write `name` and `help`, `type` or `unit`. A blank line, `# EOF` and any other comment are `NoMatch`.
- A value or timestamp that isn't a number, a `# TYPE` naming no type the formats define, or text after a sample is `ParseError::Malformed`, with nothing written.

`PrometheusReader` reads a stream a line at a time and keeps what its directives said about the last family named, as `W3c` keeps `#Fields:`. A sample of that family, by its name or one of its type's suffixes (`_bucket`, `_sum`, `_count` for a histogram), also gets `type`. The help and unit stay on `reader.family()`, so a sample copies nothing.

`reader.sample(line)` is `line` for a caller with no sink. It returns a `PrometheusSample`: the `name`, the `labels` in order, the `value` as `f64`, and where there are any, the `timestamp` and the family's `kind`. A directive updates `family()` and returns `None`, and an exemplar is read and left out.

## CSV options

By default `CsvConfig` reads RFC 4180 and drops a byte order mark. A quote inside a field that didn't open with one is text, where the RFC allows none: `a"b,c` is `a"b` and `c`. These settings change how a record reads:

| Setting | Default | What it does |
| --- | --- | --- |
| `quoting` | `strict` | `lenient` reads a broken quote as csv-core does |
| `ragged` | `kept` | `error` fails a record whose field count differs |
| `strip_bom` | `true` | Drops a UTF-8 byte order mark at the start of an input |
| `strip_nul` | `false` | Drops every NUL byte before the record splits |
| `trim` | `none` | `headers`, `fields` or `all` drops whitespace |
| `skip_initial_space` | `false` | Drops the spaces that start each field |
| `dialect` | `standard` | `elasticsearch` pads and trims as Elasticsearch `csv` does |

- `quoting: lenient` reads `"a"b,c` as `ab` and `c`, and a quote still open at the end runs the field to there. Under `strict` both are a `CsvError`.
- `ragged: error` fails a record with more or fewer fields than the header. It needs a header, or `header_row` in a reader.
- `CsvConfig` also sets the delimiter, the quote and the header, and `columns` names a column past the header: `column_<n>` from 1 (the default) or `col_<n>` from 0.
- `strip_bom` drops the mark at the start of a reader's stream too, split across chunks or not. One later in the stream is text.
- `strip_nul` is rejected by a `CsvReader`, as it frames records before they split.
- `trim` drops the whitespace after unquoting, as `str::trim` drops it. `headers` is a header row's names, `fields` is other records' values.
- `skip_initial_space` reads as Python's `skipinitialspace` does, so a quote after the spaces opens the field: `1970,  73, "Hi, Mom!"` is `1970`, `73` and `Hi, Mom!`. RFC 4180 counts the spaces as text, so by default the last two are ` "Hi` and ` Mom!"`. A reader splits records the same way.
- `dialect: elasticsearch` drops a space or tab before an opening quote and between a closing quote and the delimiter, so `a, "b,c" ,d` is `a`, `b,c` and `d`. `trim` then drops the spaces and tabs around an unquoted value, and a quoted value keeps what is inside its quotes. Without `trim` an unquoted value keeps its padding. The delimiter is never padding, so a tab-separated `a\t\tb` has an empty middle field. It can't be set with `skip_initial_space`.
- Python's `csv` module is the reference for every delimiter: under a space one with `skip_initial_space`, a run of spaces is one delimiter. A space quote with `skip_initial_space` is rejected at build.

`Csv::record` reads one input as one record and returns its field count, or a `CsvError`:

- `Unclosed` and `AfterQuote` hold the byte offset in the input as given, NUL bytes and the mark counted. `Columns` holds both counts.
- The messages are "a quoted field is not closed", "text follows a closing quote" and "expected 3 fields, got 2".
- A record that fails writes no field. Line ends after the record outside quotes are dropped, and an empty input is no record, 0.

A delimiter or quote that is `\n` or `\r` is `CsvConfigError::Separators` for `Csv` and `CsvReader` alike.

`Csv::first_record` reads the first record of a longer input and leaves the rest. Blank lines before it are skipped, and a quoted field in it may hold line ends, so `a,b\nc,d` gives `a` and `b`.

`parse` and `CsvReader::parse` give the same answers, with a `CsvError` as `ParseError::Malformed`.

## CSV streams

`csv` takes one record an input. CSV that arrives in chunks, a file or a body read block by block, goes through a `CsvReader`, one a stream. `frame` appends each record a chunk finishes, `parse` writes a record's fields, and `finish` releases the last record at the end of the stream:

```rust
use grippo::format::csv::{ColumnNames, CsvConfig, CsvReader};
use grippo::parse::Fields;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = CsvConfig::default();
    config.header_row = true;
    config.columns = ColumnNames::Col0;
    let mut reader = CsvReader::from_config(&config)?;
    let mut records = Vec::new();
    for chunk in [&b"a,b\n\"x"[..], b"\ny\",2\n"] {
        reader.frame(chunk, &mut records)?;
    }
    reader.finish(&mut records)?;
    let mut row = Fields::new();
    reader.parse(&records[0].bytes, &mut row)?;
    // a = "x\ny", b = "2"
    Ok(())
}
```

- A record ends at `\n`, `\r\n` or `\r` outside quotes, so a quoted field can hold line ends and run across any number of chunks. A blank line is no record.
- After `frame` returns an error the stream is over: each chunk after it is rejected with `ParseError::Malformed` until `finish` ends it.
- A record a chunk holds whole is borrowed from it. Only the record still open at a chunk's end is held, copied into one buffer that becomes the record.
- `max_bytes` (1 MiB) bounds every record, held or not. Past it `frame` returns `ParseError::Limit`, so the reader never holds more. The same input gives the same records and errors however it's split.
- With `header_row` the first record names the columns. It can't be set beside `header`, and `Csv::from_config` rejects it, because one input can't say whether it's the first. A name is the header as RFC 4180 reads it, written as [the field names](parse-reference.md#field-names) have it, so `say "hi"` is `["say \"hi\""]` and `grippo::path::keys` gives the header back.
- `read_all(input, |fields| ...)` reads a stream held whole in memory in one call: the same as `frame`, `finish` and `parse` of every record, with the header row read first. Nothing is handed on from a stream that doesn't frame, and the reader is ready for the next stream either way. Each record is written under the header's names, so `frame` ends a stream in `ParseError::Limit` once its rows would take more than 1 KiB of names for each byte of it, past the first MiB of names.
- A column past the header gets its `columns` name, counted from the row's start, and a short row writes fewer fields.
- A broken record, text after a closing quote or a quote still open at the end of the stream, still comes out as a record, and `parse` returns the one-record parser's `ParseError::Malformed` for it. A broken header row is `frame`'s or `finish`'s error. Under `lenient` neither is broken: both read as csv-core reads them.
- A `frame` or `finish` error ends the stream and drops what the reader held. After `finish` the next chunk starts a new stream, its first record the header again, and the records `finish` released still parse under the old names.
