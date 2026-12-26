#  Project:   grippo
#  File:      grippo-py/python/grippo/time.py
#  Purpose:   Timestamps read into instants and instants written out
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Read a timestamp in a named format into an instant, and write an instant out.

A `TimeFormat` names how a timestamp is written. `parse` reads one text in
one format, `parse_any` takes the first of several formats that reads it, and a
`TimeReader` reads a list of formats under a chain of zones: the text's own,
the record's, the batch's, the reader's and the fallback's. A read gives a
`Stamp`, and `render` writes an instant in a `RenderFormat`. `render_parts` writes
an instant given as seconds and nanoseconds, where a second or more of nanoseconds on
the last second of a minute is a leap second.

Zone arguments take a `str` or `bytes` name, a `Zone`, a `zoneinfo.ZoneInfo` or
a fixed-offset `datetime.timezone`.
"""

from grippo._errors import FormatError, RangeError, TimeError, ZoneError
from grippo._grippo import (
    RenderFormat,
    Stamp,
    TimeFormat,
    TimeReader,
    Zone,
    ZoneNames,
)
from grippo._grippo import time_parse as parse
from grippo._grippo import time_parse_any as parse_any
from grippo._grippo import time_parse_value as parse_value
from grippo._grippo import time_render as render
from grippo._grippo import time_render_parts as render_parts

__all__ = [
    "FormatError",
    "RangeError",
    "RenderFormat",
    "Stamp",
    "TimeError",
    "TimeFormat",
    "TimeReader",
    "Zone",
    "ZoneError",
    "ZoneNames",
    "parse",
    "parse_any",
    "parse_value",
    "render",
    "render_parts",
]
