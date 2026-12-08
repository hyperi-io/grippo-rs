#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/python_tables.py
# Purpose:   Write the character tables CPython's re module reads for str patterns
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write crates/grippo/src/sub/strmatch/strmatch/python_tables.rs from the running CPython.

The tables are what `re` matches for `\\w`, `\\d` and `\\s` on a str, and the
characters each cased character matches under IGNORECASE. `--check` compares
the committed file with what this interpreter writes.

    scripts/python_tables.py
    scripts/python_tables.py --check
"""

import re
import sys
from pathlib import Path

import _sre

OUT = Path(__file__).resolve().parent.parent / "crates" / "grippo" / "src" / "sub" / "strmatch" / "strmatch" / "python_tables.rs"
HEADER = """// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/python_tables.rs
// Purpose:   The character tables CPython's re module reads for str patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Written by `scripts/python_tables.py` from {version}. Do not edit.

"""


def ranges(test) -> list[tuple[int, int]]:
    """Return the runs of code points (surrogates left out) `test` accepts."""
    out: list[tuple[int, int]] = []
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF or not test(chr(c)):
            continue
        if out and out[-1][1] == c - 1:
            out[-1] = (out[-1][0], c)
        else:
            out.append((c, c))
    return out


def fold_classes() -> list[list[int]]:
    """Return each set of characters one cased character matches under re.I."""
    by_lower: dict[int, list[int]] = {}
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        by_lower.setdefault(_sre.unicode_tolower(c), []).append(c)
    extra = re._casefix._EXTRA_CASES  # noqa: SLF001
    classes: dict[tuple[int, ...], None] = {}
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        lo = _sre.unicode_tolower(c)
        pool = set(by_lower[lo])
        for other in extra.get(lo, ()):
            pool.update(by_lower.get(_sre.unicode_tolower(other), ()))
            pool.add(other)
        if len(pool) == 1:
            continue
        pattern = re.compile("(?i:" + re.escape(chr(c)) + ")")
        members = tuple(sorted(d for d in pool if pattern.fullmatch(chr(d))))
        if len(members) > 1:
            classes[members] = None
    keys = sorted(classes)
    # A character must have the same class however it is reached.
    seen: dict[int, tuple[int, ...]] = {}
    for key in keys:
        for c in key:
            if c in seen and seen[c] != key:
                sys.exit(f"U+{c:04X} is in two case classes: {seen[c]} and {key}")
            seen[c] = key
    return [list(k) for k in keys]


def render() -> str:
    """Return the text of the Rust file."""
    version = f"Python {sys.version.split()[0]}"
    out = [HEADER.format(version=version)]
    for name, test, doc in [
        ("WORD", lambda s: re.match(r"\w", s) is not None, "What `\\w` matches."),
        ("DIGIT", lambda s: re.match(r"\d", s) is not None, "What `\\d` matches."),
        ("SPACE", lambda s: re.match(r"\s", s) is not None, "What `\\s` matches."),
    ]:
        out.append(f"/// {doc}\n")
        out.append(f"pub(super) const {name}: &[(char, char)] = &[\n")
        for lo, hi in ranges(test):
            out.append(f"    ('\\u{{{lo:X}}}', '\\u{{{hi:X}}}'),\n")
        out.append("];\n\n")
    out.append("/// The characters one cased character matches under IGNORECASE.\n")
    out.append("pub(super) const FOLD: &[&[char]] = &[\n")
    for members in fold_classes():
        items = ", ".join(f"'\\u{{{m:X}}}'" for m in members)
        out.append(f"    &[{items}],\n")
    out.append("];\n")
    return "".join(out)


def main() -> int:
    """Run the command line."""
    text = render()
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") == text:
            print(f"{OUT.name} matches CPython")
            return 0
        print(f"{OUT.name} differs from what this CPython writes")
        return 1
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
