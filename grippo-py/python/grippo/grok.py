#  Project:   grippo
#  File:      grippo-py/python/grippo/grok.py
#  Purpose:   Grok parsers, the pattern library and a grok pattern as a regex
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Grok patterns run as native steps, with the stock pattern library.

`Grok` builds a list of patterns once and parses each line into a `dict`.
`expand` writes a grok pattern as a plain regex, and `date_pattern` writes a
`strptime` layout as the regex that matches it.
"""

from grippo import _grippo
from grippo._grippo import Grok, Library, chrono_date_pattern, date_pattern, expand
from grippo._grok import Capture, Expanded, GrokBuildError, GrokError, GrokParseError

MAX_CAPTURES = _grippo.GROK_MAX_CAPTURES

__all__ = [
    "MAX_CAPTURES",
    "Capture",
    "Expanded",
    "Grok",
    "GrokBuildError",
    "GrokError",
    "GrokParseError",
    "Library",
    "chrono_date_pattern",
    "date_pattern",
    "expand",
]
