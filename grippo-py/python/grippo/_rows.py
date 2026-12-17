#  Project:   grippo
#  File:      grippo-py/python/grippo/_rows.py
#  Purpose:   The rows a scrubber's report and listings return
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The rows `Report.counts()`, `Report.stand_ins()`, `skipped()` and `rules()` return.

Each is a named tuple, so it reads by name and still compares equal to the
plain tuple it holds.
"""

from typing import NamedTuple


class Count(NamedTuple):
    """How many finds of one kind one rule made, on one layer."""

    rule: str
    layer: str
    kind: str
    count: int


class StandIn(NamedTuple):
    """How many placeholders of one kind `scrub_value` wrote in values' places."""

    kind: str
    count: int


class Skipped(NamedTuple):
    """A rule or field path a build left out, and why.

    `kind` is `rule` or `field_path`.
    """

    name: str
    kind: str
    reason: str


class RuleId(NamedTuple):
    """A rule a scrubber runs, by id and layer."""

    rule: str
    layer: str


for _row in (Count, StandIn, Skipped, RuleId):
    _row.__module__ = "grippo"
