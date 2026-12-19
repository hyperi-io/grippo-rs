#  Project:   grippo
#  File:      grippo-py/python/grippo/_regex.py
#  Purpose:   The names a regex matcher takes and gives: its dialects and tiers
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The dialects `StrMatcher` reads and the tiers it runs on."""

from enum import StrEnum
from typing import TypeAlias


class Dialect(StrEnum):
    """An engine whose pattern syntax `StrMatcher` reads, as `dialect=` takes it."""

    __module__ = "grippo"

    RUST = "rust"
    JAVA = "java"
    ONIGURUMA = "oniguruma"
    JAVASCRIPT = "javascript"
    PYTHON = "python"
    PCRE = "pcre"


class Tier(StrEnum):
    """A check a match runs on, fastest first, as `StrMatcher.tier` names it.

    Attributes:
        rank: Cost rank, higher is faster: `Fixed` 7 down to `Backtracking` 1.
        class_: Worst-case complexity class, 0 to 4.
    """

    __module__ = "grippo"

    Fixed = "Fixed"
    Byte = "Byte"
    Literal = "Literal"
    LiteralSet = "LiteralSet"
    Field = "Field"
    Regex = "Regex"
    Backtracking = "Backtracking"

    @property
    def rank(self) -> int:
        """Return the cost rank, higher is faster."""
        return len(Tier) - list(Tier).index(self)

    @property
    def class_(self) -> int:
        """Return the worst-case complexity class, 0 to 4."""
        return _CLASS[self.value]


_CLASS = {
    "Fixed": 0,
    "Byte": 1,
    "Literal": 1,
    "LiteralSet": 1,
    "Field": 2,
    "Regex": 3,
    "Backtracking": 4,
}

TierCounts: TypeAlias = dict[str, int]
"""How many matchers run on each tier, as `StrMatcherSet.tier_counts` returns."""
