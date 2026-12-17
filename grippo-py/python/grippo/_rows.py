#  Project:   grippo
#  File:      grippo-py/python/grippo/_rows.py
#  Purpose:   The rows a scrubber's report and listings return
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The rows `Report.counts()`, `Report.stand_ins()`, `skipped()` and `rules()` return.

Each is a named tuple, so it reads by name and still compares equal to the
plain tuple it holds. `Diag` and `Stats` are the rows of `grippo.expr`.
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


class Diag(NamedTuple):
    """One error cel made of a CEL text, placed in it.

    `span` is `(start, end)` as `str` indices, `None` where cel gave no
    position. `line` and `col` count from 1, `col` in characters, and are 0
    with no `span`.
    """

    span: tuple[int, int] | None
    line: int
    col: int
    msg: str


class Stats(NamedTuple):
    """What cel's tree of an accepted CEL text weighs."""

    nodes: int
    max_comprehension_depth: int


for _row in (Count, StandIn, Skipped, RuleId):
    _row.__module__ = "grippo"

for _row in (Diag, Stats):
    _row.__module__ = "grippo.expr"
