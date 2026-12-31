# The Python binding

grippo's Python package runs grippo's Rust code through one native module. This page lists what each module does, then the details the [README](../grippo-py/README.md) leaves out. The Rust pages linked from each row hold the full rules, which the binding follows.

## Install and threads

PyPI has one abi3 wheel a platform, for CPython 3.11 and later. It has no wheel or source package for free-threaded Python (3.14t). A call over text or a record of 4096 bytes or more lets go of the GIL while it runs, so threads share the work. So does every scrub, every compile but those of `grippo.re` and `grippo.regex`, and a filter that runs on cel. In those two, `search`, `findall`, `split` and a template `sub` let go on text that long, for a pattern grippo runs. One that falls back keeps it under `grippo.re`, and under `grippo.regex` the `regex` package decides. `match`, `fullmatch`, `finditer`, `scanner` and a `sub` that calls a function keep it.

The glibc (manylinux) x86_64 wheel is built for x86-64-v3 with PCLMULQDQ. The musl one runs on any x86_64 CPU. The glibc one needs an Intel Haswell or newer CPU, or an AMD Excavator or newer one. An older CPU, or a VM whose CPU model lacks AVX2, can't run it. `import grippo` warns when Linux lists the CPU's features without AVX2. The aarch64 Linux, Apple Silicon macOS and Windows x86_64 builds use no target CPU flags.

One interpreter a process is supported.

- A second interpreter that shares the GIL, as mod_wsgi can make, imports grippo but gets the first one's classes. `except Refusal` doesn't catch a refusal there and `MISSING` isn't the same object.
- A second interpreter with its own GIL gets an `ImportError`.

## How fast

Each row times one call on real records, most of them from [these logs](performance.md#the-logs), against the call a Python developer writes today, from the standard library only. Where the library has two ways to do a job, both have a row and [the README](../grippo-py/README.md#how-fast) takes the faster one. Both sides give the same answer on every record before the timing, and a record they read differently stops the run. A grok row reads the lines its pattern matches.

The run is a release wheel on the bench host, one pinned core. The two sides take turns for 21 passes each and every pair of passes gives a ratio. The table has the middle one and, in the last column, the range of the standard library's time over grippo's, so under 1x is a loss. Compare the ratios and not the nanoseconds with another run. `grippo-py/benches/how_fast.py --pin --warm 45` runs it, and [how-fast.tsv](../grippo-py/benches/how-fast.tsv) holds the two calls each row times and the scrub rows, which have no standard-library side.

<details>
<summary>Nanoseconds a record, grippo against the standard library, one row a case</summary>

| Job | Case | Lines | grippo ns | stdlib ns | grippo takes | stdlib over grippo |
| --- | --- | ---: | ---: | ---: | --- | --- |
| Grok patterns | access log | 18,746 | 1,465 | 10,115 | 6.9x less time | 6.5x to 7.3x |
| | syslog line | 18,984 | 821 | 1,320 | 1.6x less time | 1.6x |
| Regex | rfc3339, syslog | 1,302 of 18,984 | 338 | 4,355 | 12.9x less time | 12.8x to 13.4x |
| | time, syslog | 18,984 | 282 | 245 | 1.1x more time | 0.8x to 0.9x |
| | date-1, syslog | 57 of 18,984 | 293 | 2,143 | 7.2x less time | 7.2x to 7.4x |
| | date-2, syslog | 3 of 18,984 | 141 | 1,555 | 11.0x less time | 10.9x to 11.2x |
| | date-3, syslog | 8,702 of 18,984 | 252 | 1,440 | 5.7x less time | 5.7x to 5.8x |
| | duration, syslog | 46 of 18,984 | 289 | 3,747 | 13.0x less time | 12.9x to 13.2x |
| | ipv4-address, syslog | 8,827 of 18,984 | 540 | 2,414 | 4.5x less time | 4.4x to 4.6x |
| | ipv6-address, syslog | 113 of 18,984 | 323 | 71,820 | 222x less time | 196x to 239x |
| | mac-address, syslog | 1 of 18,984 | 301 | 1,822 | 6.0x less time | 6.0x to 6.1x |
| | url, syslog | 145 of 18,984 | 307 | 4,681 | 15.2x less time | 15.0x to 15.6x |
| | path, syslog | 1,925 of 18,984 | 171 | 4,865 | 28.4x less time | 27.9x to 28.7x |
| | uuid, syslog | 63 of 18,984 | 205 | 920 | 4.5x less time | 4.3x to 4.5x |
| | logfmt-general, syslog | 7,247 of 18,984 | 222 | 3,606 | 16.2x less time | 16.0x to 16.4x |
| | logfmt-string, syslog | 1,312 of 18,984 | 158 | 4,030 | 25.5x less time | 25.2x to 25.7x |
| | time, access | 22,723 | 371 | 502 | 1.4x less time | 1.3x to 1.4x |
| | date-1, access | 21 of 22,723 | 403 | 3,520 | 8.6x less time | 8.6x to 9.3x |
| | date-2, access | 22,723 | 338 | 457 | 1.4x less time | 1.3x to 1.4x |
| | duration, access | 7 of 22,723 | 402 | 7,233 | 17.9x less time | 17.7x to 18.1x |
| | ipv4-address, access | 18,746 of 22,723 | 547 | 880 | 1.6x less time | 1.6x |
| | url, access | 10,152 of 22,723 | 795 | 5,662 | 7.1x less time | 7.0x to 7.2x |
| | path, access | 20,703 of 22,723 | 581 | 2,824 | 4.9x less time | 4.8x to 5.0x |
| | uuid, access | 20 of 22,723 | 175 | 1,622 | 9.3x less time | 9.1x to 9.6x |
| | logfmt-general, access | 3,556 of 22,723 | 203 | 6,401 | 31.3x less time | 29.5x to 35.0x |
| Regex findall | IPv4 address, access | 18,746 of 22,723 | 325 | 3,871 | 11.9x less time | 11.6x to 12.0x |
| Regex sub | IPv4 address, access | 18,746 of 22,723 | 355 | 3,972 | 11.2x less time | 11.1x to 11.2x |
| Regex findall | key=value, syslog | 1,431 of 18,984 | 174 | 1,208 | 7.0x less time | 6.9x to 7.0x |
| Regex sub | key=value, syslog | 1,431 of 18,984 | 195 | 1,259 | 6.5x less time | 6.4x to 6.6x |
| Word lists | bad, syslog, whole words | 3,631 of 18,984 | 327 | 2,874 | 8.8x less time | 8.6x to 9.0x |
| | bad, syslog, anywhere | 7,615 of 18,984 | 154 | 2,550 | 16.6x less time | 16.2x to 16.8x |
| | good, syslog, whole words | 568 of 18,984 | 310 | 2,764 | 8.9x less time | 8.7x to 9.0x |
| | good, syslog, anywhere | 9,335 of 18,984 | 185 | 2,416 | 13.0x less time | 12.9x to 13.1x |
| | info, syslog, whole words | 1,389 of 18,984 | 316 | 1,890 | 6.0x less time | 5.9x to 6.0x |
| | info, syslog, anywhere | 1,734 of 18,984 | 106 | 1,094 | 10.1x less time | 6.9x to 10.4x |
| | warning, syslog, whole words | 58 of 18,984 | 308 | 1,816 | 5.9x less time | 5.8x to 6.0x |
| | warning, syslog, anywhere | 210 of 18,984 | 94 | 883 | 9.4x less time | 9.2x to 9.6x |
| Timestamps | web server log time | 22,723 | 117 | 5,621 | 47.8x less time | 46.5x to 49.4x |
| | syslog time | 18,984 | 234 | 4,217 | 18.0x less time | 17.9x to 18.3x |
| | web server log time, cut up | 22,723 | 117 | 438 | 3.7x less time | 3.7x to 3.8x |
| | syslog time, cut up | 18,984 | 234 | 353 | 1.5x less time | 1.5x |
| | ISO 8601 time | 2,737 | 114 | 60 | 1.9x more time | 0.5x to 0.6x |
| | ISO 8601 time, a batch | 2,737 | 83 | 92 | 1.1x less time | 1.1x |
| | ISO 8601 time, strptime | 2,737 | 114 | 5,011 | 43.9x less time | 42.8x to 44.4x |
| CSV logs | CSV lines | 5,004 | 620 | 908 | 1.5x less time | 1.4x to 1.5x |
| Stream splitting | split a stream, bytes.split | 37,850 | 79 | 96 | 1.2x less time | 1.2x to 1.3x |
| | split a stream, readlines | 37,850 | 81 | 50 | 1.7x more time | 0.6x to 0.7x |
| | split a stream to a list, readlines | 37,850 | 62 | 52 | 1.2x more time | 0.8x to 0.9x |
| Batches | access log | 18,746 | 1,512 | 10,530 | 7.0x less time | 6.9x to 7.1x |
| | CSV lines | 5,004 | 657 | 564 | 1.2x more time | 0.8x to 0.9x |
| JSON field reads | read 4 fields, network sensor events | 3,582 | 716 | 3,505 | 4.9x less time | 4.8x to 5.0x |
| CEL filters | network sensor events | 64 of 3,582 | 250 | 3,449 | 13.9x less time | 13.7x to 16.0x |
| CEL over a parsed record | network sensor events | 64 of 3,582 | 156 | 104 | 1.5x more time | 0.7x |
| JSON field reads | read 4 fields, honeypot sessions | 2,737 | 1,959 | 25,507 | 13.0x less time | 12.7x to 13.5x |
| CEL filters | honeypot sessions | 3 of 2,737 | 314 | 25,191 | 80.4x less time | 77.9x to 81.7x |
| CEL over a parsed record | honeypot sessions | 3 of 2,737 | 180 | 129 | 1.4x more time | 0.7x to 0.8x |

</details>

The CSV rows time 5,004 records, which are 556 one-line records read nine times. The corpus holds four more with a line break in a quoted field, and those are left out.

The losses are one ISO 8601 time against `fromisoformat`, a clock time near the start of a syslog line (`time, syslog`), the `readlines` rows, a batch of CSV lines and [a CEL filter on a dict](#a-cel-filter-on-a-dict). See [what to use instead](performance.md#where-alternatives-win).

One ISO 8601 time stays a loss because of what a call returns. `time.parse` gives a `Stamp` that holds the instant, the offset the text named, the offset in force, where the zone came from and how a daylight saving gap or fold resolved. `datetime.fromisoformat` gives a `datetime` that holds the instant. A batch pays for the call into Rust once and still builds one `Stamp` a text, which puts it 9 ns a text ahead.

### A CEL filter on a dict

`Program.matches` on a dict looks up each field the filter names once, so its cost grows with the filter and not with the record. `scripts/py_call_cost.py` counts it against a Python function that tests the same fields.

| Filter | grippo instructions | Python instructions | grippo takes |
| --- | ---: | ---: | --- |
| one field | 826 | 679 | 1.2x more |
| two fields | 1,473 | 1,077 | 1.4x more |
| five fields | 3,022 | 2,595 | 1.2x more |
| 16 fields | 10,863 | 8,584 | 1.3x more |
| `ProgramSet` of four filters | 5,643 | 9,718 | 1.7x less |

The call into Rust comes on top of the lookups, so one filter is a loss and a set is a win. These records match. One that fails on its first field takes up to 1.5 times what Python takes.

The whole dict is written as JSON first for a program `engine` calls `"cel"`, a set with one that cel runs, and `whole_record=True`.

## Modules

| Module | What it does | Rules |
| --- | --- | --- |
| `grippo` | `Scrubber`, `StrMatcher`, `StrMatcherSet`, `GlobMatcher`, `LiteralSet`, `Field`, `Program`, `ProgramSet`, `PathSet`, `read_path` | [strmatch](strmatch.md), [field](field.md), [scrub](scrub.md) |
| `grippo.grok`, `grippo.compose` | grok patterns, and parsers joined from typed parts | [grok](grok.md), [compose](compose.md) |
| `grippo.format` | `ParsePlan`, `Formats` and each stock format, chains included | [formats](formats.md), [parse](parse.md) |
| `grippo.framing`, `grippo.charset`, `grippo.decode` | streams split into records, text transcoded, payloads decoded | [framing](framing.md) |
| `grippo.time`, `grippo.number` | timestamps read and written, number text read | [time](time.md) |
| `grippo.json`, `grippo.path`, `grippo.record` | raw JSON reads and edits, paths, layered records | [json](json.md), [reads](reads.md), [record](record.md) |
| `grippo.xml` | XML to JSON and records, path reads | [xml](xml.md) |
| `grippo.expr` | CEL text read as a tree | [python-cel](python-cel.md) |
| `grippo.re` | Python's `re`, with grippo's matcher under some patterns | [below](#in-place-of-re) |
| `grippo.pygrok` | pygrok 1.0.0's `Grok`, for code that uses it now | [moving from pygrok](pygrok.md) |
| `grippo.regex` | the `regex` package, with grippo under some patterns | [below](#in-place-of-regex) |
| `grippo.convert`, `grippo.domain`, `grippo.html`, `grippo.text`, `grippo.uri`, `grippo.windows`, `grippo.ua`, `grippo.ip` | text conversions, domains, HTML, log-line escapes, white space, code names, `${NAME}` references, URIs, Windows command lines, user agents, IP sets | [convert](convert.md), [domain](domain.md), [uri](uri.md), [windows](windows.md), [ua](ua.md) |
| `grippo.check` | your own grok definition checked by `check.pattern(name, regex, lines)`, in your tests | [your own fields](grok-reference.md#your-own-fields) |
| `grippo.cost`, `grippo.fp`, `grippo.score` | the measured cost of a primitive, its false-positive estimate where one was made and each job's score out of 10 | [performance](performance.md), [false-positives](false-positives.md), [scores.tsv](data/scores.tsv) |

## Scrubbing

Build one `Scrubber` and share it across threads.

- `scrub_text_or_none(text)` gives the scrubbed text, or `None` when there's no change, so a caller that just wants to know skips the copy.
- A value runs on through a lone surrogate in `scrub_text` and is masked whole. A surrogate outside a masked value comes back as it went in.
- `scrub_value(value, *, default=None, max_depth=32, max_strings=64, max_nodes=100_000)` reads any Python value the way a log record's fields are read.
  - The outermost dict's own keys and string values are always read.
  - A list or dict that `max_strings` or `max_nodes` cuts partway reads as `["<elided: N more items>"]` or `{"<elided>": "N more entries"}` with N its length, and so does each holding it below the record, so a value never goes out without the keys beside it, as `{"value": ..., "name": "password"}` needs.
  - A container `max_depth` deep reads `<depth limit>`, and one inside itself `<cycle>`. NaN and the infinities read by name.
  - Anything else, such as `bytes`, `datetime`, `Decimal` or a `set`, goes through `default`, `str` when `None`, and one that raises reads `<unprintable TYPE>`. Keys are scrubbed too, and their order is kept.
- In `scrub_value`, a tuple, or a two-item list inside a list, whose first item names a credential keeps the name and masks the value, as a header list holds them. An int past 64 bits reads as its decimal text. `None` or an empty string under a credential name is kept, as there is nothing in it.
- `Scrubber(only_rules=[...])` builds just those config rules. `without_rules=[...]` leaves rules out by id, a PII check or the credential-field rule included.
- `Scrubber(redaction="hash", hash_key=...)` writes `[<RULE>_<32 hex>]`, the first 16 bytes of HMAC-SHA384 over the secret, keyed as [below](#keys-and-hash-keys).
- The PII layer checks card numbers, IBANs, email addresses and phone numbers.

## Credential functions

These need no `Scrubber`:

- `is_credential_name(name, parent=None, *, extra=None)` says whether a field name holds a credential, and `mask_text(text, mask=MASK_VALUE, *, extra=None)` masks every credential value in a text. `extra` adds terms to `SENSITIVE_FIELDS`, a `frozenset`, for that call.
- The text layer and `mask_text` mask a header value an HTTP client's error quotes as rejected, whole and past `\` escapes: `Illegal header value b'Basic dXNlcg=='` keeps its head and quotes and loses the value, and so do `Invalid header value`, requests' `return character(s) in header value:` and Go's `invalid header field value` and `invalid HTTP header value`. One that never closes is masked to the end of its line.
- `mask_url_userinfo(text, mask=MASK_VALUE, *, keep_user=True)` masks every URL password, and the user too with `keep_user=False`. `MASK_VALUE` is `***REDACTED***`.
- `url_passwords(text)` lists every URL password in a text, as written.
- `url_userinfos(text)` lists every URL userinfo in a text, as written: `user:password`, or `user` alone for `ssh://git@host`. The authority ends at the first `/`, `?` or `#`, so `https://h/a@b` has none, and not at white space, so a guard on one value refuses it when the list isn't empty. An empty userinfo is listed as `""`. `url_passwords` reads further so a password holding `/`, `?` or `#` is masked whole.
- `rule_token(rule)` gives the stem of the token a rule writes: `rule_token("credit-card")` is `CREDIT_CARD`, written as `[CREDIT_CARD_REDACTED]`.

## Keys and hash keys

- Every layer reads every key in `scrub_value` and counts what it finds once. A key holding a secret becomes the mask, and any other key a layer changes becomes what it writes: `{"bob@example.com": 1}` comes back as `{"[EMAIL_REDACTED]": 1}`.
- Two keys of one dict that would read the same, two addresses under `redaction="mask"`, would lose a value, so every name and value in the dict comes back as `[CREDENTIAL_FIELD_REDACTED]`, the second name ending `_2`. Each counts as `malformed`. `redaction="hash"` keeps them apart.
- `hash_key` is at least 16 bytes. A shorter key can be found by trying keys against one token, and with it a hashed card number or short id found by trying every value. `short_hash_key=True` takes one, to match tokens an older short key wrote. An empty key is a `ValueError` either way.

## Rules and policies

`Scrubber(...)` compiles every regex, so build it once and reuse it. To scrub under several settings, compile the rules once and build a policy for each.

- `ScrubRules(config=None, *, layers=None, strict=True, only_rules=None, without_rules=None)` compiles the rules. `rules.policy(*, ...)` takes `Scrubber`'s keywords and gives a `Scrubber` over them that compiles nothing. Its `strict=None` keeps the rules' strictness.
- A policy's `layers` are a subset of those compiled. Every policy over the same rules shares the buffers of a call.
- `rules.skipped()`, `rules.rules()` and `len(rules)` list what the compile left out, what it holds and how many checks that is.

## Rule ids

- An id in `only_rules` or `without_rules` that no rule has is a `ValueError` naming it and the argument it came from.
- `known_rules(config=None)` gives a `RuleId(rule, layer)` for every id a `Scrubber` built from that config accepts, grippo's bundled rules by default. It builds nothing.
- `PII_RULES` is the id of every PII check, in the order they run, and `FIELD_RULE` is `credential-field`, the id of a value redacted for its field name.
- `Scrubber.rules()` gives `(rule, layer)` for each rule that scrubber runs.
- `Scrubber.skipped()` gives `(name, kind, reason)` for each rule or `except_fields` path the build left out. `kind` is `rule` or `field_path`.

## Fields and literal sets

- `Field(name)` is one of grippo's field parsers, named for the grok pattern it reads: `IPV4`, `IPV6`, `MAC`, `UUID`, `HOSTNAME`, `EMAILADDRESS`, `TIMESTAMP_ISO8601`, `UNIXPATH` and the rest in `FIELD_NAMES`. Each reads exactly as its `regex`, leftmost first. `find_all` uses the regex to find the next place to look, and the others run it only on text past ASCII.
- `fullmatch(text)` says whether the field, read from the start, takes all of the text. `scan(text, at=0)` gives where it ends from an index, and `find_all(text)` the `(start, end)` of each match. Indices are `str` indices.
- The first call on a text that isn't ASCII encodes it as UTF-8 once. A `scan(text, at)` or `StrMatcher.search(text, pos)` counts characters from the index last asked about, so a loop through a text, or through two in turn, costs time in proportion to its length. The thread holds those last two texts until others replace them. A text with a lone surrogate is encoded on every call.
- `Field("IPV6", validate=True)` takes an address whole with no `:` or `.` beside it that would extend it, and `Field("PORT", validate=True)` holds a port to 16 bits. `IPV4` holds each octet to 255 or less with or without it.
- `LiteralSet(literals, *, boundary=False)` finds every literal in one pass. `find_all(text)` gives `(start, end, index)`: leftmost first, the longest at one start, none overlapping. With `boundary`, a match has no ASCII letter or digit beside it, and a literal that fails that gives way to a shorter one at the same start, as `(?<![A-Za-z0-9])(?:...)(?![A-Za-z0-9])` does with its alternatives longest first.

## Grok parsers

`grippo.grok.Grok` builds a list of grok patterns once and parses each line into a `dict`. The match that starts earliest wins, and a tie goes to the pattern listed first. A line is `str` or `bytes`, and a long one releases the GIL.

```python
from grippo.grok import Grok

parser = Grok("grok:web", "%{IPORHOST:client} %{WORD:verb} %{NUMBER:bytes:int}")
parser.parse("10.0.0.7 GET 512")  # {"client": "10.0.0.7", "verb": "GET", "bytes": 512}
parser.parse("nothing here")  # None
```

- A capture typed `:int`, `:float` or `:boolean` is an `int`, `float` or `bool` where its text reads as one, and any other is a `str`. A name captured twice is a `list`. `[a][b]` is the key `"a.b"`.
- `span="whole"` matches all of the line, `dialect="oniguruma"` reads Oniguruma's syntax, and `drop_empty=True` writes no field for a capture that matched nothing. `Grok.from_config(name, config)` takes the keys of grippo's grok config as a `dict`.
- `lossy_utf8=True` reads each invalid UTF-8 sequence of a line as one U+FFFD, as VRL's lossy decode does, so `.` and `GREEDYDATA` match it and the capture holds the U+FFFD. Without it a line with an invalid byte reads as bytes and no `.` takes the byte.
- `parse_indexed(line)` adds the place of the pattern that matched, `parse_many(lines)` reads a list, and `tier`, `blocked` and `explain()` say which patterns run on native steps.
- `Library` holds the definitions, `expand(pattern)` writes a grok pattern as a regex and its captures, and `date_pattern(strptime_format)` writes a date layout as the regex that matches it.
- `grippo.compose` has `literal`, `field`, `run`, `until`, `until_next`, `one_of`, `start` and `end`. `Part.then`, `Part.or_` and `Part.optional` join them, and `Part.build(name)` returns a `Grok`.

## Field paths

- `read_path(record, segments)` gives what a JSON record, `str` or `bytes`, holds at a path of keys, one key a step, into objects only and never an array. A string is its decoded text, a bool `true` or `false`, and a number a `NumberText`, a `str` printed as `serde_json` prints it: `1.50` reads `1.5`, `1e2` reads `100.0` and `-0` reads `-0.0`.
- A field with no text is a marker: `MISSING` for an absent key or a step into a value that isn't an object, `NULL`, and `COMPOSITE` for an object or an array. A marker comes back from `pickle` and `copy` as itself, so `is MISSING` still holds. A record nested past 64 levels, malformed where the path reads, or holding a key on the path twice in one object, is a `ValueError`, because `json.loads` keeps the last of two keys and grippo's lookups the first.
- `PathSet(paths, *, dots_only=False)` parses many paths once and reads them all from one record: `read(record)` for JSON as `str` or `bytes` in one parse, and `read_mapping(record)` for a parsed `Mapping`, with no `json.dumps`. Each result is what `read_path` gives for that path, in the order given. A path is `a.b`, `a["b.c"]` for a key holding a dot, or `a[0]` for an array element, which `read_path` never reads. `dots_only=True` splits at each `.` as `parse_path` does, so `c[0]` is one key. `steps(i)` gives path `i` as a tuple of `str` keys and `int` positions.
- `read_mapping` looks each key up with its `Mapping`'s `get`, so a `dict`, `MappingProxyType` and `ChainMap` read alike, a `defaultdict` gains no key and a `ChainMap` is read layer by layer.
  - What another `Mapping`'s own `get` does for an absent key is its own.
  - An absent key, a parent that isn't a `Mapping` or a list, and a position past the end are `MISSING`.
  - A `str` is its text and a `bool` `true` or `false`. An `int` and a finite `float` are the `NumberText` that `read` gives for the same JSON number: an `int` is its digits to 64 bits and `normalised_number`'s text past that, so `2**70` is `1.1805916207174113e+21`. A `float` that isn't finite is `inf`, `-inf` or `nan`. `None` is `NULL`, and a list, tuple, `Mapping` or value of any other type is `COMPOSITE`. An `int` of more digits than Python converts (4300 by default) raises `ValueError`.
  - A decoded JSON text has lost what `read` keeps: `-0` is `0` and `1e400` is `inf`.
- `parse_path("a.b")` gives `("a", "b")`, and `None` for empty text or an empty key. `present_text(found)` is the text when it is non-empty, else `None`. `normalised_number(text)` prints JSON number text as `read_path` does, and leaves text that is no JSON number as it is.

## Patterns and CEL filters

```python
from grippo import Program, Refusal, StrMatcher

StrMatcher("^web-[0-9]+$").is_match("web-12")  # True
program = Program.compile('host.startsWith("prod-") && severity > 3')
program.matches(b'{"host":"prod-1","severity":5}')  # True
program.eval(b'{"host":"prod-1"}')  # Outcome(error='missing_root'), false in an if
program.explain()  # 'and(prefix(host, "prod-"), Gt(severity, Int(3)))'
try:
    Program.compile('tags.exists(t, t == "hot")')
except Refusal as refused:
    refused.why, refused.span  # ('a method outside the lowered subset', (5, 11))
Program.compile('tags.exists(t, t == "hot")', fallback=True).engine  # 'cel'
```

- `StrMatcher(pattern)` reads a regex as Rust's regex does, and runs the cheapest check that gives its answer.
- `Program.compile` lowers a CEL filter to grippo's checks over raw JSON, with cel's meaning and no interpreter. A form it can't lower raises `Refusal`, or with `fallback=True` runs on cel-rust, which still rejects invalid text, a filter past a limit and `matches()` without `allow_regex=True`.
- `eval(record)` gives an `Outcome`, true only for a match, with the name of any error cel would raise. `ValueProgram` gives a value, and `names(text)` lists the fields and calls a filter reads.
- Every keyword, error name and presence rule: [docs/python-cel.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python-cel.md).

## In place of `re`

`from grippo import re` has `re`'s API. Two kinds of pattern can run on grippo:

- one that stands for a few fixed texts that don't all start with one character, such as `GET|POST` or `[Ee]rror`
- a row of characters and classes that starts with a class, a repeated character or `^`, such as `([a-z]+)=([0-9]+)`

`re` compiles every other pattern, and the functions, flags, warnings and errors are the running interpreter's own. A kind runs on grippo where it takes at most 15% more instructions than on `re` over 4 characters and at most 1% more over 16 or more. A compile with 20 short searches after it is held to the same 1%. See what each kind costs on both in `scripts/py_re_kinds.json`.

A `str` pattern with `\d` or `\w` runs on grippo on Python 3.14 alone, because each Python knows other digits and letters. With `re.ASCII`, or with `[0-9]` in place of `\d`, it runs on grippo on every version.

`re` also searches a `str` of up to 1,024 bytes in UTF-8 with a character past U+07FF, such as Chinese or an emoji, where the pattern has 11 or more copies of `\w`, as `\w{1,20}` does. The first such search on grippo would take over 10 million instructions to build an engine.

`re.Match.group` and the other methods of `re.Pattern` and `re.Match` take either library's object, as `map(re.Match.group, matches)` needs. `type(p) is re.Pattern` is `False`, so test with `isinstance`.

`grippo.re` also reads a `str` with a lone surrogate, a buffer such as a `bytearray` and a subclass such as `numpy.str_` or `markupsafe.Markup`. Test a match with `m.re == p`, because `m.re is p` can be false there.

## In place of `regex`

`from grippo import regex` has the API of the [`regex` package](https://pypi.org/project/regex/), which has to be installed. The [two kinds of pattern](#in-place-of-re) `grippo.re` takes run on grippo on every Python, under `VERSION0` and with no flag but `ASCII` or `UNICODE`. `regex` compiles every other pattern and gives the functions, flags and errors.

`search` on 494 log lines of 168 characters each, from `grippo-py/benches/regex_swap.py`:

| Pattern | `regex` ns | `grippo.regex` ns | Runs on |
| --- | ---: | ---: | --- |
| `(\w+)=(\S+)` | 1,522 | 164 | grippo |
| `GET\|POST\|DELETE` | 839 | 160 | grippo |
| `\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}` | 568 | 178 | grippo |
| `^(\S+)\s+(\S+)\s+(\S+)` | 654 | 228 | grippo |
| `[A-Za-z_][A-Za-z0-9_]*\(\)` | 361 | 135 | grippo |
| `[0-9]+` | 296 | 191 | grippo |
| `\b\d{1,3}(?:\.\d{1,3}){3}\b` | 762 | 762 | `regex` |
| `\b(ERROR\|WARN\|INFO\|DEBUG)\b` | 977 | 975 | `regex` |
| `/(?:[\w.-]+/)*[\w.-]+` | 584 | 584 | `regex` |
| `user[= ](\S+)` | 347 | 347 | `regex` |

A `sub` that finds nothing in a text shorter than any match is slower, at about 101 ns against 85. A pattern left to `regex` takes up to 8% longer to compile. On a pattern grippo has, a call with `overlapped=True` or `partial=True` takes up to 26% longer.

`regex` also answers these on a pattern grippo has:

- an argument only `regex` has, such as `overlapped=True` or `partial=True`
- a method only `regex` has, such as `captures`. After `detach_string` the match still holds the text
- a `\w` or `\d` without `ASCII`, on a `str` with a character from U+0540 on, or on one past ASCII of over 4,096 bytes

Test a match with `m.re == p`, because `m.re is p` can be false. Test a type with `isinstance`, as for `re`.

## Filter sets

```python
from grippo import ProgramSet

filters = ProgramSet.compile(['host == "a"', 'host == "b"', "severity > 3"])
filters.matching(b'{"host":"b","severity":5}')  # [1, 2]
```

- `ProgramSet.compile(texts, ...)` takes `Program.compile`'s keywords and lowers many filters together. Each field they read is found once a record, and every `field == "literal"` on one field is one hash lookup.
- `matching(record)` gives the place of every filter that holds, in order.
- A text that refuses is left out, and `refused()` gives `(index, Refusal)` for each. The text that needs a 65th field path raises `Refusal`, its `index` that text's place.

## Errors and version

- `GrippoError` is an `Exception` and the base of `Refusal` and `PanicError`. An argument grippo can't take is still a `ValueError` or `TypeError`.
- A panic in grippo raises `PanicError`, so `except Exception` takes it. It's a bug in grippo, whatever the input.
- `__version__` is the installed wheel's version. It's left out of `__all__`, so `from grippo import *` keeps the importer's own.
