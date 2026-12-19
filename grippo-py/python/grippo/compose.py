#  Project:   grippo
#  File:      grippo-py/python/grippo/compose.py
#  Purpose:   Typed primitives composed into a grok parser with no pattern text
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Typed primitives composed into a `grippo.grok.Grok`, with no pattern text.

A `Part` is a literal, a field scanner, a run of characters, a run up to a
literal, a choice of literals or an anchor. Parts join with `Part.then`,
`Part.or_` and `Part.optional`, and `Part.build` returns the parser.
"""

from grippo import _grippo
from grippo._grippo import Chars, Part
from grippo._grok import ComposeError

end = _grippo.compose_end
field = _grippo.compose_field
literal = _grippo.compose_literal
one_of = _grippo.compose_one_of
run = _grippo.compose_run
start = _grippo.compose_start
until = _grippo.compose_until
until_next = _grippo.compose_until_next

__all__ = [
    "Chars",
    "ComposeError",
    "Part",
    "end",
    "field",
    "literal",
    "one_of",
    "run",
    "start",
    "until",
    "until_next",
]
