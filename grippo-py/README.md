# grippo

Bring the fastest Rust Grok, regex, CEL and scrubbing to Python.

<!-- BADGES:START -->
[![Build Status](https://github.com/hyperi-io/grippo-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/grippo-rs/actions)
[![PyPI](https://img.shields.io/pypi/v/grippo?logo=python)](https://pypi.org/project/grippo/)
[![Python Version](https://img.shields.io/pypi/pyversions/grippo?logo=python)](https://pypi.org/project/grippo/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://www.apache.org/licenses/LICENSE-2.0)
<!-- BADGES:END -->

grippo parses, filters and scrubs logs and events. Its core is Rust.

Using `re`, `regex` or `pygrok` already? Change the import and keep the rest of your code.

```python
from grippo import re  # was: import re
from grippo import regex  # was: import regex
from grippo.pygrok import Grok  # was: from pygrok import Grok
```

With the last two, keep the `regex` package installed: grippo hands it the patterns it doesn't run itself.

```sh
pip install grippo
```

```python
from grippo.grok import Grok

grok = Grok("sshd", "from %{IPV4:ip} port %{INT:port:int}")
grok.parse("Accepted password for root from 10.1.2.3 port 22")
# {'ip': '10.1.2.3', 'port': 22}
```

Saved you some time and CPU? [Star it on GitHub](https://github.com/hyperi-io/grippo-rs).

## How fast

Time a call takes against Python's standard library doing the same job, on real logs.

| Job | grippo runs |
| --- | --- |
| Grok patterns | Up to 7x faster on 4x less CPU than `re` running the same regex |
| Regex | Up to 222x faster on 510x less CPU than `re` |
| Word lists | Up to 17x faster on 18x less CPU than a `re` alternation |
| Web and syslog timestamps | Up to 4x faster on 4x less CPU than `datetime.fromisoformat` on the text cut into ISO order |
| JSON field reads | Up to 13x faster on 14x less CPU than `json.loads` |
| CEL filters | Up to 80x faster on 78x less CPU than `json.loads` and Python code |

See [the full table, the losses and how we ran it](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md#how-fast).

## Optimised Primitives

grippo is built from optimised tuned typed primitives, one per sub-pattern: a literal, an IPv4 address, a timestamp. Each does one job and carries none of a general engine's baggage. Each regex reports its [tier](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md#tiers) and cost.

`grippo.compose` joins the field scanners into a parser with no pattern text.

## Grok and regex

Your grok and regex rules run on grippo with no rewrite. `StrMatcher` takes `re`'s calls (`search`, `match`, `fullmatch`, `finditer`, `findall`, `sub`, `split`) and runs each on [the cheapest tier](https://github.com/hyperi-io/grippo-rs/blob/main/docs/strmatch.md) that gives the same answer. `dialect="python"` reads a pattern as `re` does.

```python
from grippo import StrMatcher

m = StrMatcher(r"user=(?P<user>\w+)", dialect="python")
m.search("login user=alice ok").group("user")  # 'alice'
```

## Formats and nesting

grippo reads [syslog, CEF, LEEF, NDJSON, XML, CSV, key=value, container, web access and AWS logs](https://github.com/hyperi-io/grippo-rs/blob/main/docs/formats.md). A chain reads a log wrapped inside another in one pass, outermost first. Here a CEF event arrives inside a syslog line:

```python
from grippo import ParsePlan

plan = ParsePlan("syslog > cef")
fields = plan.parse(
    b"<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob"
).fields
fields["hostname"], fields["cef.suser"]  # ('fw01', 'bob')
```

`grippo.framing` splits a stream into records, `grippo.time` reads timestamps, and `grippo.json` and `grippo.path` read fields from raw JSON with no `json.loads`.

## CEL filters

`Program` runs [CEL](https://cel.dev) [filters](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python-cel.md) on your records, with the cel crate's answers. `ProgramSet` runs many and reads each field once a record.

```python
from grippo import Program

Program.compile('event.dns.type == "answer"').matches(
    b'{"event":{"dns":{"type":"answer"}}}'
)  # True
```

## Scrub

`Scrubber` finds [secrets, credentials and PII](https://github.com/hyperi-io/grippo-rs/blob/main/docs/scrub.md) in text, JSON or any Python value and masks or hashes each. It returns the record rewritten and a report of finds by rule that never holds a value.

```python
from grippo import Scrubber

text, report = Scrubber().scrub_text("login password=hunter2 from alice@example.com")
```

## Docs and help

- [The Python reference](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md): every module, class and keyword.
- What each one-line swap runs on grippo and what it leaves out: [`re`](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md#in-place-of-re), [`regex`](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md#in-place-of-regex) and [`pygrok`](https://github.com/hyperi-io/grippo-rs/blob/main/docs/pygrok.md).
- [How the parts fit together](https://github.com/hyperi-io/grippo-rs/blob/main/docs/architecture.md), in the Rust crate the binding runs.
- [What changed between releases](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md).

One abi3 wheel a platform runs on CPython 3.11 and later. A long call lets go of the GIL, so threads share the work.

A bug or a question goes in an [issue](https://github.com/hyperi-io/grippo-rs/issues). Report a security problem through [the security policy](https://github.com/hyperi-io/grippo-rs/blob/main/SECURITY.md).

grippo is [Apache-2.0](https://github.com/hyperi-io/grippo-rs/blob/main/LICENSE).
