#  Project:   grippo
#  File:      grippo-py/python/grippo/expr.py
#  Purpose:   The syntax tree and the size of a CEL text
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""The syntax tree of a CEL text, and what `check` finds in one.

`parse` reads a text into frozen `Node`s, with each span in `str` indices and
no cel type in them. `check` says whether `Program.compile` takes a text, and
lists every error cel made of one it doesn't.
"""

from grippo._grippo import Node, check, parse
from grippo._rows import Diag, Stats

__all__ = ["Diag", "Node", "Stats", "check", "parse"]
