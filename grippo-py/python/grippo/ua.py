#  Project:   grippo
#  File:      grippo-py/python/grippo/ua.py
#  Purpose:   User agent strings read with a uap-core style rule table
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""User agent strings read with a uap-core style rule table."""

from grippo._grippo import UaParser
from grippo._text_types import Client, Device, Os, UaError, UserAgent

__all__ = ["Client", "Device", "Os", "UaError", "UaParser", "UserAgent"]
