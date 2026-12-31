#  Project:   grippo
#  File:      grippo-py/python/grippo/_pygrok_read.py
#  Purpose:   How `grippo.pygrok` reads definitions and expands a pattern
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The definitions and the expansion under `grippo.pygrok`."""

import re
from collections.abc import Mapping
from functools import cache
from typing import Any

from grippo._grippo import _pygrok_patterns
from grippo._pygrok import DEFINED, UNDEFINED

# The most characters of definitions a pattern may copy in, so one that refers to itself ends.
_MAX_EXPANDED = 1 << 24
_ENDLESS = "a definition refers to itself, or copies in over 16 Mi characters"
# No reference holds a `%`, so each character is read once.
_FAR_NAME = re.compile(r"%{[^}%]*[^\0-\x7f]")


def regex() -> Any:
    """Return the `regex` package, which pygrok runs on."""
    try:
        import regex as package  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError as why:
        raise ImportError(
            "this pattern needs the regex package, as pygrok does: pip install regex"
        ) from why
    return package


@cache
def defaults() -> dict[str, str]:
    """Return pygrok's default definitions, by name."""
    held = dict(_pygrok_patterns())
    for name in UNDEFINED:
        del held[name]
    return held | DEFINED


def read(path: str) -> dict[str, str]:
    """Return a file's definitions: a name, a space and its text on each line."""
    held = {}
    with open(path) as lines:
        for line in map(str.strip, lines):
            if line and not line.startswith("#"):
                # pygrok cuts a line with no space before its last character.
                end = line.find(" ")
                held[line[:end]] = line[end:].strip()
    return held


def expand(text: str, defined: Mapping[str, str], types: dict[str, str]) -> str:
    """Return `text` with each reference as a group of its definition, and fill in `types`.

    A reference with a type that a pass's first step leaves is text, as pygrok leaves it.
    """
    room = _MAX_EXPANDED

    def group(found: re.Match[str]) -> str:
        nonlocal room
        name, *field = found.groups()
        held = defined[name]
        room -= len(held)
        if room < 0:
            raise RecursionError(_ENDLESS)
        # `+` raises for a definition that isn't text, as pygrok does.
        return (f"(?P<{field[0]}>" if field else "(") + held + ")"

    for _ in range(len(defined) + 1):
        types.update(_words(text).findall(r"%{\w+:(\w+):(\w+)}", text))
        text = _words(text).sub(r"%{(\w+):(\w+)(?::\w+)?}", group, text)
        text = _words(text).sub(r"%{(\w+)}", group, text)
        if _words(text).search(r"%{\w+(:\w+)?}", text) is None:
            return text
    raise RecursionError(_ENDLESS)


def _words(text: str) -> Any:
    """Return `regex` for a reference past ASCII, as `re` has no combining marks in `\\w`."""
    return regex() if _FAR_NAME.search(text) else re
