#  Project:   grippo
#  File:      grippo-py/python/grippo/cost.py
#  Purpose:   What each primitive costs, in nanoseconds on the reference host
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""What a primitive costs, beside the tier it runs on.

The tier is the worst case a hostile line can force. The cost is a price in
nanoseconds on the reference host for an ordinary line. The table holds `x86_64`
rows only, so `of` is `None` on any other machine. Compare costs in 2x bands
(`Cost.band`), not to the nanosecond.
"""

from grippo._grippo import (
    REFERENCE_BYTES,
    Cost,
    Linear,
)
from grippo._grippo import cost_of as of
from grippo._grippo import cost_primitives as primitives

__all__ = ["REFERENCE_BYTES", "Cost", "Linear", "of", "primitives"]
