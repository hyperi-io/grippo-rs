#  Project:   grippo
#  File:      grippo-py/python/grippo/uri/percent.py
#  Purpose:   Percent-decoding with plus, bad-escape and UTF-8 modes
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""Percent-decoding with a mode for each reading in use."""

from grippo._grippo import uri_percent_decode as decode
from grippo._text_types import PercentError

__all__ = ["PercentError", "decode"]
