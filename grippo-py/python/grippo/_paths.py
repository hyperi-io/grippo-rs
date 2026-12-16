#  Project:   grippo
#  File:      grippo-py/python/grippo/_paths.py
#  Purpose:   What `read_path` returns, and the path helpers around it
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""What `read_path` finds at a field path: its text, or a marker."""

from typing import Final, TypeAlias, final


@final
class Marker:
    """A field that holds no text: `MISSING`, `NULL` or `COMPOSITE`."""

    __module__ = "grippo"
    __slots__ = ("_name",)

    def __init__(self, name: str) -> None:
        self._name = name

    def __repr__(self) -> str:
        """Return the marker's name."""
        return self._name

    def __reduce__(self) -> str:
        """Return the marker's name, so pickle and copy give back the one `grippo` holds."""
        return self._name


class NumberText(str):
    """A JSON number's text as `serde_json` prints it.

    `read_path` returns one for a number, so a caller tells `1.5` the number from
    `"1.5"` the string, and compares a number with `normalised_number`.
    """

    __module__ = "grippo"
    __slots__ = ()


MISSING: Final = Marker("MISSING")
NULL: Final = Marker("NULL")
COMPOSITE: Final = Marker("COMPOSITE")

# `TypeAlias`, not the `type` statement, which Python 3.11 can't read.
Found: TypeAlias = str | Marker
"""What a record holds at a path: its text, or a marker."""


def parse_path(text: str) -> tuple[str, ...] | None:
    """Split a dotted path into its keys, or return `None` for an empty key.

    There is no escape and no array index, so `a.b` is the keys `a` and `b`.
    """
    keys = tuple(text.split("."))
    return None if "" in keys else keys


def present_text(found: Found) -> str | None:
    """Return `found` when it is non-empty text, else `None`."""
    return found if isinstance(found, str) and found else None
