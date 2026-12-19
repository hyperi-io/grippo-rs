#  Project:   grippo
#  File:      grippo-py/python/grippo/number.py
#  Purpose:   A number's text read as a value, by one of two stated readings
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A number's text read as an `int` or `float`.

`reading="exact"` never rounds an integer: a whole number past 64 bits has no
value and the text is the truth. `reading="cel"` reads as a CEL context built
from JSON does, so a whole number past 64 bits is the nearest double.
"""

from grippo._grippo import number_from_hint as from_hint
from grippo._grippo import number_read as read
from grippo._grippo import number_value as value

__all__ = ["from_hint", "read", "value"]
