#  Project:   grippo
#  File:      grippo-py/python/grippo/score.py
#  Purpose:   The score out of 10 of the job each primitive does
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Whether a primitive earns its place in grippo, as three marks from 0 to 10.

`common` is how many public projects that match text do the job, `faster` is
grippo's work against the fastest of what people use today, and `small` is the
lines the job adds. `all` lists every job with its readers and its score. A
reader is named by its Rust module and name, such as `field.IPV4` or
`text.expand_vars`. `FLOOR` is the least each mark may be and `PASS` the least
an overall may be, so `FLOOR.overall` means nothing.
"""

from grippo._grippo import SCORE_FLOOR as FLOOR
from grippo._grippo import SCORE_PASS as PASS
from grippo._grippo import Score
from grippo._grippo import score_all as all
from grippo._grippo import score_of as of

__all__ = ["FLOOR", "PASS", "Score", "all", "of"]
