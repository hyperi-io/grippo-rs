<!-- doc-age: history -->
0.5.13 is the pickup release. Already using the regex or grok crate, or Python's `re`, `regex` or `pygrok`? Change the import and keep the rest of your code.

```rust
use grippo::regex::Regex; // was regex::Regex
use grippo::grok_crate::Grok; // was grok::Grok
```

```python
from grippo import re  # was: import re
from grippo import regex  # was: import regex
from grippo.pygrok import Grok  # was: from pygrok import Grok
```

`grippo::grok_crate` is added in 0.5.13. It has the grok crate's API, its 320 default patterns and its answers. Your build stops compiling Oniguruma, a C library. A pattern it can't read the same way is refused when you compile it. [Moving from the grok crate](https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok-crate.md) lists those and the speed of each row.

`grippo.pygrok` and `grippo.regex` are added in 0.5.13. `grippo.pygrok` has pygrok 1.0.0's `Grok`, default patterns and answers. `grippo.regex` has the API of the third-party `regex` package. Keep `regex` installed for both: it runs the patterns grippo doesn't. [Moving from pygrok](https://github.com/hyperi-io/grippo-rs/blob/main/docs/pygrok.md) and [in place of `regex`](https://github.com/hyperi-io/grippo-rs/blob/main/docs/python.md#in-place-of-regex) have the speed of each and what stays on `regex`.

The swaps are the quick way to move code you have. New code gets more from [grippo's own API](https://github.com/hyperi-io/grippo-rs#grok-and-regex).

## Fixed

- An error message cuts a name over 64 bytes and puts `...` after it. A refused document with a very long name gave a message several times its size. The error's fields hold the whole name.
- `aws_s3` reads a line with two spaces between columns, as 0.5.10 did.
- `aws_s3` refuses JSON text that holds an S3 line. It took it for one.
- A search of a `str` from a given byte no longer returns a match that splits a character.
- A long list of grok patterns uses less memory on a line none of them match.
- A Java date pattern with both `H` and `h` reads the time. Without an `a` it read midnight.
- A Java date pattern that reads one number twice refuses a text where the two values differ.
- A Java date pattern with an offset and a region, such as `2026-11-01T01:30:00-05:00[America/New_York]`, takes the offset. It took the region's first 01:30, an hour out.
- In Python, a `width` or `prefix_len` out of range is a `ValueError` at any size.
- The Python wheel holds the licence of each piece of code copied into grippo.

## Faster

Each figure is instructions against 0.5.12, on the same input.

- `contains` on a JSON string that holds JSON takes 16% fewer.
- A 256 KB syslog file read as INI takes 23% fewer.

More in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0513).
