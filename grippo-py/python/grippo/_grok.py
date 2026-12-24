#  Project:   grippo
#  File:      grippo-py/python/grippo/_grok.py
#  Purpose:   The rows and exceptions of grok and compose
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The rows `grippo.grok.expand` returns and the exceptions grok and compose raise."""

from typing import NamedTuple

from grippo._errors import GrippoError


class Capture(NamedTuple):
    """One capture of an expanded pattern: the field it writes and how it is typed.

    `hint` is `text`, `int`, `float`, `bool`, `ip`, `timestamp` or `json`.
    `filter` is `lowercase`, `uppercase`, `nullif(VALUE)` or None.
    """

    field: str
    hint: str
    filter: str | None


class Expanded(NamedTuple):
    """A grok pattern as a regex.

    Capture `i` is the group named `g{i}`, and `captures[i]` says what it writes.
    """

    regex: str
    captures: list[Capture]


Capture.__module__ = Expanded.__module__ = "grippo.grok"


class GrokError(GrippoError, ValueError):
    """A grok pattern, a definition or a date format that didn't expand."""

    __module__ = "grippo.grok"


class GrokBuildError(GrippoError, ValueError):
    """A grok parser that didn't build.

    The cause is a `GrokError` where a pattern didn't expand.
    """

    __module__ = "grippo.grok"


class GrokParseError(GrippoError):
    """A grok parse that passed a bound, such as a backtracking pattern's budget."""

    __module__ = "grippo.grok"


class ComposeError(GrippoError, ValueError):
    """Parts that don't make a parser."""

    __module__ = "grippo.compose"
