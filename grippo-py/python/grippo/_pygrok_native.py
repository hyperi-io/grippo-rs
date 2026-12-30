#  Project:   grippo
#  File:      grippo-py/python/grippo/_pygrok_native.py
#  Purpose:   An expanded pygrok pattern as grippo's grok reads it
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The patterns of `grippo.pygrok` that run on grippo: plain ones, written out for its grok."""

import re
from collections.abc import Mapping
from functools import cache, lru_cache

from grippo._grippo import _pygrok_patterns, _PygrokMatcher
from grippo._pygrok_read import expand

# The default definitions grippo's grok has a scanner or a quicker text for.
_FIELDS = (
    *(
        "USERNAME",
        "INT",
        "BASE10NUM",
        "POSINT",
        "NONNEGINT",
        "WORD",
        "NOTSPACE",
        "SPACE",
    ),
    *(
        "DATA",
        "GREEDYDATA",
        "QUOTEDSTRING",
        "UUID",
        "IPV6",
        "IPV4",
        "HOSTNAME",
        "URIPATH",
    ),
    *("URIPARAM", "WINPATH", "YEAR", "HOUR", "MINUTE", "SECOND", "TIME"),
)
_OPEN = re.compile(r"\((?:\?(?:P?<([A-Za-z_][A-Za-z_0-9]*)>|(:|>|=|!))|(?!\?))")
_REPEAT = re.compile(r"(?:([*+?])|\{([0-9]*)(?:(,)([0-9]*))?\})([?+]?)")
_ESCAPED_ANCHORS = {"A": r"\A", "Z": r"\z", "b": r"\b", "B": r"\B"}
_ASCII_CODE = re.compile(r"\\x([0-7][0-9A-Fa-f])")
_CONTROLS = {"n": "\n", "r": "\r", "t": "\t"}

# The characters that `\w` and `\b` read differently in `regex`.
_ODD_WORDS = re.compile("[\u00b2\u00b3\u00b9\u00bc-\u00be\u200c\u200d]")
_HAS_WORDS = re.compile(r"\\[wWbB]")
# `IPV6` has a `\d`, which is any script's digit in `regex` and 0 to 9 in grippo's scanner.
_PAST_ASCII = re.compile(r"[^\0-\x7f]")


# The memory of grippo's regex engine grows with the square of the groups.
_MOST_GROUPS = 255


class _NotPlain(Exception):
    """A construct only the `regex` package is sure to read as pygrok does."""


@cache
def _scanners() -> dict[str, str]:
    """Return the name of each field grippo scans for, by the end of its group's text."""
    held = dict(_pygrok_patterns())
    return {expand(held[name], held, {}) + ")": name for name in _FIELDS}


# Code that builds a `Grok` for each line relies on `regex` keeping what it compiles.
@lru_cache(maxsize=128)
def compiled(
    text: str,
) -> tuple[_PygrokMatcher | None, re.Pattern[str] | None, bool]:
    """Return the expanded pattern `text` on grippo, or `None` where `regex` must read it.

    With it comes what `regex` must match itself: a text past ASCII that the second value finds a
    character in, and one with a newline where the third is true.
    """
    try:
        written, names, anchored = _written(text, _scanners())
        matcher = _PygrokMatcher(written, names)
    except (_NotPlain, ValueError):
        return None, None, False
    if "%{IPV6" in written:
        return matcher, _PAST_ASCII, anchored
    return matcher, _ODD_WORDS if _HAS_WORDS.search(text) else None, anchored


def _written(text: str, scanners: Mapping[str, str]) -> tuple[str, list[str], bool]:
    """Return `text` as Oniguruma reads it, the name of each group, and whether it has `^` or `$`.

    Oniguruma's `^` and `$` match at each line, so they are `regex`'s in a text of one line.
    """
    out: list[str] = []
    names: list[str] = []
    # Whether each open group is a lookahead, which takes no repeat.
    checks: list[bool] = []
    at = 0
    repeatable = False
    while at < len(text):
        char = text[at]
        if opened := _OPEN.match(text, at):
            at = opened.end()
            name, kind = opened.groups()
            group = ""
            if name:
                if name in names or len(names) == _MOST_GROUPS:
                    raise _NotPlain
                group = f"g{len(names):04}"
                names.append(name)
            field = None
            if kind is None or kind == ":":
                field = next(
                    (end for end in scanners if text.startswith(end, at)), None
                )
            if field is None:
                out.append(f"(?<{group}>" if group else f"(?{kind or ':'}")
                checks.append(kind in ("=", "!"))
                repeatable = False
                continue
            at += len(field)
            scanner = f"%{{{scanners[field]}{':' if group else ''}{group}}}"
            # `%%{` is text to grippo's reader.
            out.append(f"(?:{scanner})" if out and out[-1] == "%" else scanner)
            repeatable = True
        elif char == ")" and checks:
            out.append(")")
            repeatable = not checks.pop()
            at += 1
        elif char in "|^$":
            out.append(char)
            repeatable = False
            at += 1
        elif char in "*+?{":
            repeat = _REPEAT.match(text, at)
            if repeat is None or not repeatable:
                raise _NotPlain
            out.append(_repeat(repeat))
            repeatable = False
            at = repeat.end()
        elif char == "[":
            members, at = _class(text, at + 1)
            out.append(members)
            repeatable = True
        elif char == "\\" and text[at + 1 : at + 2] in _ESCAPED_ANCHORS:
            out.append(_ESCAPED_ANCHORS[text[at + 1]])
            repeatable = False
            at += 2
        elif char in "()":
            raise _NotPlain
        else:
            item, at = _item(text, at)
            plain = len(item) > 1 or char == "."
            out.append(item if plain else _literal(item))
            repeatable = True
    if checks:
        raise _NotPlain
    return "".join(out), names, "^" in out or "$" in out


def _repeat(found: re.Match[str]) -> str:
    sign, low, comma, high, how = found.groups()
    if sign:
        return str(sign + how)
    if not (low or high) or how == "+":
        raise _NotPlain
    if not comma:
        # Oniguruma reads the `?` of `{n}?` as another repeat.
        return f"{{{low}}}"
    return f"{{{low or 0},{high}}}{how}"


def _literal(char: str) -> str:
    return f"\\{char}" if char in "\\.^$|?*+()[]{}&-~" else char


def _item(text: str, at: int) -> tuple[str, int]:
    """Return the character at `at`, or a `\\d` and its like, and the place after it."""
    char = text[at]
    if char != "\\":
        return char, at + 1
    escaped = text[at + 1 : at + 2]
    if escaped and escaped in "dDwWsS":
        return f"\\{escaped}", at + 2
    if escaped in _CONTROLS:
        return _CONTROLS[escaped], at + 2
    if code := _ASCII_CODE.match(text, at):
        return chr(int(code[1], 16)), code.end()
    if not escaped or escaped.isalnum() or not escaped.isascii():
        raise _NotPlain
    return escaped, at + 2


def _class(text: str, at: int) -> tuple[str, int]:
    """Return the class whose members start at `at`, each written out, and the place after it."""
    out = "["
    if text.startswith("^", at):
        out += "^"
        at += 1
    start = at
    while at < len(text):
        if text[at] == "]" and at > start:
            return out + "]", at + 1
        if text.startswith("[:", at):
            raise _NotPlain
        low, at = _item(text, at)
        if len(low) > 1:
            out += low
            continue
        out += _literal(low)
        # A `-` is a range only between two characters.
        if text.startswith("-", at) and not text.startswith("-]", at):
            if text.startswith("[:", at + 1) or at + 1 == len(text):
                raise _NotPlain
            high, at = _item(text, at + 1)
            if len(high) > 1:
                out += f"\\-{high}"
            elif low > high:
                raise _NotPlain
            else:
                out += f"-{_literal(high)}"
    raise _NotPlain
