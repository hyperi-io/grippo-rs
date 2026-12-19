#  Project:   grippo
#  File:      grippo-py/python/grippo/fp.py
#  Purpose:   How often each check is wrong when it accepts
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""How often a check is wrong when it accepts, beside what it costs.

An estimate is one number from 0 to 100: of 100 things the check accepts on
grippo's reference mix, about that many aren't the thing it names. It belongs
to the check, so it isn't a confidence in one match, and your data will differ.
A check is named by its kind and name: `field.IPV4`, `parser.syslog` or
`scrub.credit-card`.
"""

from grippo._grippo import (
    NO_THRESHOLD,
    FpEstimate,
)
from grippo._grippo import fp_all as all  # noqa: A004
from grippo._grippo import fp_definition_hash as definition_hash
from grippo._grippo import fp_of as of
from grippo._grippo import fp_of_in as of_in

__all__ = ["NO_THRESHOLD", "FpEstimate", "all", "definition_hash", "of", "of_in"]
