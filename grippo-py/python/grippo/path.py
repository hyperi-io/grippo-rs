#  Project:   grippo
#  File:      grippo-py/python/grippo/path.py
#  Purpose:   grippo's field path type and the helpers that read a field name's keys
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A field path in grippo's grammar, and the helpers a parser's field names use.

`Path.parse` reads `a.b`, `a["b.c"]` for a key holding a dot, and `a[0]` for a
position in an array. `parse_path` in the top-level package reads dots alone.
"""

from grippo._grippo import (
    PATH_MAX_DOTTED_PARTS as MAX_DOTTED_PARTS,
)
from grippo._grippo import (
    Path,
)
from grippo._grippo import (
    path_after_key as after_key,
)
from grippo._grippo import (
    path_below as below,
)
from grippo._grippo import (
    path_canonical as canonical,
)
from grippo._grippo import (
    path_first_key as first_key,
)
from grippo._grippo import (
    path_key_part as key_part,
)
from grippo._grippo import (
    path_keys as keys,
)
from grippo._grippo import (
    path_needs_quotes as needs_quotes,
)
from grippo._grippo import (
    path_push_key as push_key,
)

__all__ = [
    "MAX_DOTTED_PARTS",
    "Path",
    "after_key",
    "below",
    "canonical",
    "first_key",
    "key_part",
    "keys",
    "needs_quotes",
    "push_key",
]
