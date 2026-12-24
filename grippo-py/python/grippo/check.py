#  Project:   grippo
#  File:      grippo-py/python/grippo/check.py
#  Purpose:   Check a grok definition of your own in your own tests
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Check a grok definition of your own, in your own tests.

`import grippo` doesn't load this module, so import it where you use it:

    from grippo import check

    check.pattern("ASSET", "[A-Z]{2}[0-9]{4}", {
        "on AB1234 now": "AB1234",
        "no asset": None,
    })

In Python a part of your own is a regex, which grippo runs, so no scan can
disagree with it. It can fail to build, take the wrong text or none, or run
slower than it needs to.
"""

from collections.abc import Mapping

from grippo._grippo import Grok, Library

__all__ = ["pattern"]


def pattern(name: str, regex: str, lines: Mapping[str, str | None]) -> list[str]:
    """Check `regex` as the grok definition `name`, and return what is worth a look.

    `lines` gives each line the text the definition should take from it, or
    None. At least one line has to have some. The notes returned say whether it
    takes the place of a stock name, and why the regex engine runs it if it does.

    Raises:
        GrokBuildError: When the definition doesn't build.
        AssertionError: Naming each line that gave other text.
    """
    library = Library()
    stock = library.get(name) is not None
    library.add(name, regex)
    grok = Grok("grok:check", f"%{{{name}:own}}", library=library)
    wrong = []
    for line, want in lines.items():
        got = (grok.parse(line) or {}).get("own")
        if got != want:
            wrong.append(f"on {line!r} expected {want!r}, got {got!r}")
    if not any(lines.values()):
        wrong.append("no line you gave has text it should take")
    if wrong:
        raise AssertionError("\n  ".join([f"{name}, problems: {len(wrong)}", *wrong]))
    notes = [f"it takes the place of grippo's own {name}"] if stock else []
    if grok.blocked[0] is not None:
        notes.append(f"the regex engine runs it, not native steps: {grok.blocked[0]}")
    return notes
