# Moving from pygrok

`grippo.pygrok` has the constructor, attributes, default patterns and answers of [pygrok](https://pypi.org/project/pygrok/) 1.0.0. Change the import, and the rest of your code stays as it is. New code takes [`grippo.grok`](python.md#grok-parsers), which gives typed values, takes bytes and reads a list of patterns at once.

```python
# from pygrok import Grok
from grippo.pygrok import Grok

grok = Grok("%{WORD:name} is %{WORD:gender}, %{NUMBER:age:int}")
grok.match("gary is male, 25")  # {"name": "gary", "gender": "male", "age": 25}
```

Keep the `regex` package installed, as pygrok needs it too. A pattern runs on grippo where it gives pygrok's answer, and on `regex` everywhere else.

## What you gain

Nanoseconds a line, or a constructor, with one core pinned. The logs are real ones.

| Pattern | Lines | pygrok | `grippo.pygrok` | Times faster |
| --- | --- | ---: | ---: | ---: |
| `%{SYSLOGLINE}` | 1,007 syslog | 9,499 | 2,153 | 4.4 |
| `%{COMBINEDAPACHELOG}` | 3,593 access log | 13,487 | 1,998 | 6.8 |
| `^%{COMBINEDAPACHELOG}$` | 112 access log | 13,052 | 1,869 | 7.0 |
| `%{COMMONAPACHELOG}` | 3,802 access log | 9,699 | 1,637 | 5.9 |
| `%{QS:request} %{NUMBER:status:int} %{NUMBER:bytes:int}` | 3,781 access log | 3,432 | 2,829 | 1.2 |
| `%{IP:ip} %{WORD:word}` | 194 syslog | 55,909 | 2,961 | 18.9 |
| `%{IP:ip}` | 526 syslog | 57,683 | 3,420 | 16.8 |
| `%{WORD:word} %{WORD:word}` | 1,011 syslog | 1,471 | 1,305 | 1.1 |
| `%{COMBINEDAPACHELOG}` | 1,011 syslog, none matching | 148,197 | 114 | 1,305.1 |
| `%{IP:ip}` | 485 syslog, none matching | 109,629 | 374 | 293.6 |
| `%{SYSLOGLINE}` | 3,802 access log, none matching | 34,309 | 377 | 91.1 |
| `%{CISCOFW106023}` | 1,011 syslog, none matching | 3,197 | 116 | 27.5 |
| `%{SYSLOGLINE}` | none, the first `Grok(..)` | 6,541,842 | 3,568,617 | 1.8 |
| `%{SYSLOGLINE}` | none, a second `Grok(..)` | 417,890 | 51,517 | 8.1 |

Both sides gave the same answer on every line first. `grippo-py/benches/pygrok_swap.py` runs these rows and 7 more, and none is slower than pygrok.

## What runs on `regex`

- 24 of the 302 default patterns: `BACULA_LOGLINE`, `BASE16FLOAT`, `BASE16NUM`, `CISCOFW106100`, `CISCOFW313005`, `HTTPD_ERRORLOG`, `MONGO_QUERY`, `MONGO_SLOWQUERY`, `NAGIOSLOGLINE`, `RPROCESSING`, `RT_FLOW1` to `RT_FLOW3`, `RUUID`, `SYSLOGPAMSESSION`, and those that start with `HAPROXY` or `RAILS3` except `HAPROXYCAPTUREDREQUESTHEADERS` and `HAPROXYCAPTUREDRESPONSEHEADERS`.
- A pattern with a field name used twice, an option such as `(?i)`, a lookbehind, a backreference, an atomic group, a POSIX class such as `[[:alpha:]]`, or more than 255 fields.
- A pattern that needs backtracking, as `%{NUMBER:n}\W` and most lookaheads do.
- A text with a newline, under a pattern with `^` or `$`. Strip the line's newline and it runs on grippo.
- A text past ASCII, under a pattern with `%{IPV6}` or `%{IP}`. Under any other pattern with `\w` or `\b`, only one that holds U+00B2, U+00B3, U+00B9, U+00BC to U+00BE, U+200C or U+200D.

## Limits

- Characters that Unicode added after version 16 aren't in grippo's `\w`, `\d` and `\s`. `regex` has them.
- Without `regex` installed, a pattern or a text that needs it raises `ImportError`.
- `SHOREWALL` raises `regex.error`, as it does in pygrok.
- On Windows, outside Python's UTF-8 mode, pygrok garbles the `ä` in its `MONTH` pattern, so it misses `Mär`. grippo reads it.
- A definition that refers to itself without end raises `RecursionError`, and so does a pattern that copies in over 16 Mi characters of definitions.
- A changed `regex.DEFAULT_VERSION` applies to the patterns that run on `regex` alone.
- A function in another package that takes a `pygrok.Grok` still needs one.

`grippo-py/tests/test_pygrok.py` runs both libraries over every default pattern on real logs, and over custom definitions and 3,000 random patterns. It fails on any answer or type of error that isn't the same.
