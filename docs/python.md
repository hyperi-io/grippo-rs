# The Python binding

grippo's Python package runs grippo's Rust code through one native module. This page lists what each module does, then the details the [README](../grippo-py/README.md) leaves out. The Rust pages linked from each row hold the full rules, which the binding follows.

## Install and threads

PyPI has one abi3 wheel a platform, for CPython 3.11 and later. It has no wheel or source package for free-threaded Python (3.14t). A call over text or a record of 4096 bytes or more lets go of the GIL while it runs, and so does every scrub, every compile and a filter that runs on cel, so threads share the work.

The Linux x86_64 wheel is built for x86-64-v3 with PCLMULQDQ. It needs an Intel Haswell (2013) or newer CPU, or an AMD Excavator (2015) or newer one. An older CPU, or a VM whose CPU model lacks AVX2, can't run it. The aarch64 Linux, Apple Silicon macOS and Windows x86_64 builds use no target CPU flags.

## How fast

Each row times one call on real corpus records against the call a Python developer writes today, from the standard library only. Both sides give the same answer on every record before the timing, and a record they read differently stops the run. The `scrub_text` and `scrub_json` rows have no standard-library side, so their answers are held to [the frozen list](benchmarks.md#the-grind-tools) alone. The run is a release wheel on the bench host, one pinned core, best of 9 passes. The core settled at 3.0 to 3.3 GHz for both sides, so compare the ratios and not the nanoseconds with another run. `grippo-py/benches/how_fast.py` runs it and writes `grippo-py/benches/how-fast.tsv`, which also holds the two calls each row times.

<details>
<summary>Nanoseconds a record, grippo against the standard library, one row a case</summary>

| Job | Case | grippo ns | stdlib ns | grippo takes |
| --- | --- | ---: | ---: | --- |
| Grok patterns | access log | 1,340 | 1,966 | 1.5x less time |
| | syslog line | 856 | 1,710 | 2.0x less time |
| Regex | literal, access | 84 | 132 | 1.6x less time |
| | literal list, access | 169 | 426 | 2.5x less time |
| | IPv4 address, access | 226 | 1,112 | 4.9x less time |
| | anchored pattern, access | 217 | 257 | 1.2x less time |
| | case-insensitive, access | 104 | 1,344 | 12.9x less time |
| | literal list, syslog | 87 | 401 | 4.6x less time |
| | process and pid, syslog | 141 | 7,891 | 56.1x less time |
| | key=value, syslog | 124 | 2,105 | 16.9x less time |
| Regex findall | IPv4 address, access | 575 | 3,288 | 5.7x less time |
| Regex sub | IPv4 address, access | 515 | 3,403 | 6.6x less time |
| Regex findall | key=value, syslog | 230 | 2,142 | 9.3x less time |
| Regex sub | key=value, syslog | 210 | 2,240 | 10.7x less time |
| Word lists | syslog lines, boundary off | 206 | 2,288 | 11.1x less time |
| | syslog lines, boundary on | 467 | 3,341 | 7.1x less time |
| | book chapters, boundary off | 3,643 | 27,619 | 7.6x less time |
| | book chapters, boundary on | 19,162 | 125,274 | 6.5x less time |
| Timestamps | web server log time | 119 | 5,372 | 45.0x less time |
| | syslog time | 206 | 4,200 | 20.4x less time |
| | ISO 8601 time | 138 | 72 | 1.9x more time |
| | ISO 8601 time, a batch | 103 | 99 | about the same |
| | ISO 8601 time, strptime | 136 | 5,230 | 38.4x less time |
| CSV logs | CSV lines | 713 | 978 | 1.4x less time |
| Stream splitting | split a stream, bytes.split | 80 | 95 | 1.2x less time |
| | split a stream, readlines | 80 | 43 | 1.9x more time |
| | split a stream to a list, readlines | 66 | 43 | 1.5x more time |
| Batches | access log | 1,575 | 2,210 | 1.4x less time |
| | CSV lines | 709 | 1,026 | 1.4x less time |
| JSON field reads | read 4 fields, beats records | 2,007 | 4,053 | 2.0x less time |
| | read 4 fields, endpoint records | 2,921 | 7,210 | 2.5x less time |
| CEL filters | beats records | 733 | 3,963 | 5.4x less time |
| | endpoint records | 1,533 | 6,948 | 4.5x less time |
| CEL over a parsed record | beats records | 3,249 | 218 | 14.9x more time |

</details>

The CSV rows time 5,166 whole records. The corpus holds 36 more lines that a line break cuts inside a quoted field, and those are left out.

The ISO 8601 rows, the `readlines` rows and CEL over a parsed record are the losses. [Where alternatives win](performance.md#where-alternatives-win) says where the time goes.

The ISO 8601 rows stay losses because of what a call returns. `time.parse` gives a `Stamp` that holds the instant, the offset the text named, the offset in force, where the zone came from and how a daylight saving gap or fold resolved. `datetime.fromisoformat` gives a `datetime` that holds the instant. Reading the text is the smaller part of the call. The call into Rust and building the `Stamp` cost about as much as `fromisoformat` takes in all. A batch pays for the call once and still builds one `Stamp` a text, which leaves it about 4 ns a text behind.

`Program.matches` on a dict writes the dict as JSON and reads it back, so it takes about 15 times as long as the same condition written in Python. Pass the raw record as `bytes` where you have it.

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
| `grippo.convert`, `grippo.domain`, `grippo.html`, `grippo.text`, `grippo.uri`, `grippo.windows`, `grippo.ua`, `grippo.ip` | text conversions, domains, HTML, log-line escapes, URIs, Windows command lines, user agents, IP sets | [convert](convert.md), [domain](domain.md), [uri](uri.md), [windows](windows.md), [ua](ua.md) |
| `grippo.cost`, `grippo.fp` | each primitive's cost and false-positive estimate | [performance](performance.md), [false-positives](false-positives.md) |

## Scrubbing

Build one `Scrubber` and share it across threads.

- `scrub_text_or_none(text)` gives the scrubbed text, or `None` when there's no change, so a caller that just wants to know skips the copy.
- A value runs on through a lone surrogate in `scrub_text` and is masked whole. A surrogate outside a masked value comes back as it went in.
- `scrub_value(value, *, default=None, max_depth=32, max_strings=64, max_nodes=100_000)` reads any Python value the way a log record's fields are read. A dict's own keys and string values are always read. A list or dict that `max_strings` or `max_nodes` cuts partway reads as `["<elided: N more items>"]` or `{"<elided>": "N more entries"}` with N its length, and so does each holding it below the record, so a value never goes out without the keys beside it, as `{"value": ..., "name": "password"}` needs. A container `max_depth` deep reads `<depth limit>`, and one inside itself `<cycle>`. NaN and the infinities read by name. Anything else, such as `bytes`, `datetime`, `Decimal` or a `set`, goes through `default`, `str` when `None`, and one that raises reads `<unprintable TYPE>`. Keys are scrubbed too, and their order is kept.
- In `scrub_value`, a tuple, or a two-item list inside a list, whose first item names a credential keeps the name and masks the value, as a header list holds them. An int past 64 bits reads as its decimal text. `None` or an empty string under a credential name is kept, as there is nothing in it.
- `Scrubber(only_rules=[...])` builds just those config rules. `without_rules=[...]` leaves rules out by id, a PII check or the credential-field rule included.
- `Scrubber(redaction="hash", hash_key=...)` writes `[<RULE>_<32 hex>]`, the first 16 bytes of HMAC-SHA384 over the secret, keyed as [below](#keys-and-hash-keys).
- The PII layer checks card numbers, IBANs, email addresses and phone numbers.

The module functions need no `Scrubber`:

- `is_credential_name(name, parent=None, *, extra=None)` says whether a field name holds a credential, and `mask_text(text, mask=MASK_VALUE, *, extra=None)` masks every credential value in a text. `extra` adds terms to `SENSITIVE_FIELDS`, a `frozenset`, for that call.
- The text layer and `mask_text` mask a header value an HTTP client's error quotes as refused, whole and past `\` escapes: `Illegal header value b'Basic dXNlcg=='` keeps its head and quotes and loses the value. One that never closes is masked to the end of its line.
- `mask_url_userinfo(text, mask=MASK_VALUE, *, keep_user=True)` masks every URL password, and the user too with `keep_user=False`. `MASK_VALUE` is `***REDACTED***`.
- `url_passwords(text)` lists every URL password in a text, as written.
- `url_userinfos(text)` lists every URL userinfo in a text, as written: `user:password`, or `user` alone for `ssh://git@host`. The authority ends at the first `/`, `?` or `#`, so `https://h/a@b` has none, and not at white space, so a guard on one value refuses it when the list isn't empty. An empty userinfo is listed as `""`. `url_passwords` reads further so a password holding `/`, `?` or `#` is masked whole.
- `rule_token(rule)` gives the stem of the token a rule writes: `rule_token("credit-card")` is `CREDIT_CARD`, written as `[CREDIT_CARD_REDACTED]`.

## Keys and hash keys

- Every layer reads every key in `scrub_value` and counts what it finds once. A key holding a secret becomes the mask, and any other key a layer changes becomes what it writes: `{"bob@example.com": 1}` comes back as `{"[EMAIL_REDACTED]": 1}`.
- Two keys of one dict that would read the same, two addresses under `redaction="mask"`, would lose a value, so the whole value comes back as the mask, counted once as `malformed`. `redaction="hash"` keeps them apart.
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

- `Field(name)` is one of grippo's field parsers, named for the grok pattern it reads: `IPV4`, `IPV6`, `MAC`, `UUID`, `HOSTNAME`, `EMAILADDRESS`, `TIMESTAMP_ISO8601`, `UNIXPATH` and the rest in `FIELD_NAMES`. Each reads exactly as its `regex`, leftmost first, with no regex run unless a non-ASCII digit needs one.
- `fullmatch(text)` says whether the field, read from the start, takes all of the text. `scan(text, at=0)` gives where it ends from an index, and `find_all(text)` the `(start, end)` of each match. Indices are `str` indices.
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
- `read_mapping` looks each key up with its `Mapping`'s `get`, so a `dict`, `MappingProxyType` and `ChainMap` read alike, a `defaultdict` gains no key and a `ChainMap` is read layer by layer. What another `Mapping`'s own `get` does for an absent key is its own. An absent key, a parent that isn't a `Mapping` or a list, and a position past the end are `MISSING`. A `str` is its text and a `bool` `true` or `false`. An `int` and a finite `float` are the `NumberText` that `read` gives for the same JSON number: an `int` is its digits to 64 bits and `normalised_number`'s text past that, so `2**70` is `1.1805916207174113e+21`. A `float` that isn't finite is `inf`, `-inf` or `nan`. `None` is `NULL`, and a list, tuple, `Mapping` or value of any other type is `COMPOSITE`. An `int` of more digits than Python converts (4300 by default) raises `ValueError`. A decoded JSON text has lost what `read` keeps: `-0` is `0` and `1e400` is `inf`.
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
- `Program.compile` lowers a CEL filter to grippo's checks over raw JSON, with cel's meaning and no interpreter. A form it can't lower raises `Refusal`, or runs on cel-rust 0.16.1 with `fallback=True`.
- `eval(record)` gives an `Outcome`, true only for a match, with the name of any error cel would raise. `ValueProgram` gives a value, and `names(text)` lists the fields and calls a filter reads.
- Every keyword, error name and presence rule: [docs/python-cel.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python-cel.md).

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
