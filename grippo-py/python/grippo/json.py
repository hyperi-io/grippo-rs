#  Project:   grippo
#  File:      grippo-py/python/grippo/json.py
#  Purpose:   Reads of a JSON record's bytes that build no value tree
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A JSON record read on its bytes, with no parse into Python objects.

`depth_within` guards untrusted input, `read_keys` looks at the top-level members
and `repeated_key` at those of every object, `edit_keys` strips or sets the top-level
ones in place, `unwrap_strings` writes the strings that hold JSON as that JSON, and
`LiteralRowSet` answers many `path == literal` rows at once. `bytes` and `str` records
are both taken, and an offset is a byte offset for `bytes` and a `str` index for `str`.
"""

from grippo._grippo import (
    JSON_MAX_DEPTH as MAX_DEPTH,
)
from grippo._grippo import (
    Edit,
    LiteralRowSet,
)
from grippo._grippo import (
    json_depth_within as depth_within,
)
from grippo._grippo import (
    json_edit_keys as edit_keys,
)
from grippo._grippo import (
    json_is_closed as is_closed,
)
from grippo._grippo import (
    json_is_valid as is_valid,
)
from grippo._grippo import (
    json_read_keys as read_keys,
)
from grippo._grippo import (
    json_repeated_key as repeated_key,
)
from grippo._grippo import (
    json_unwrap_strings as unwrap_strings,
)
from grippo._grippo import (
    json_without_bom as without_bom,
)
from grippo._rows import Member, RepeatedKey

__all__ = [
    "MAX_DEPTH",
    "Edit",
    "LiteralRowSet",
    "Member",
    "RepeatedKey",
    "depth_within",
    "edit_keys",
    "is_closed",
    "is_valid",
    "read_keys",
    "repeated_key",
    "unwrap_strings",
    "without_bom",
]
