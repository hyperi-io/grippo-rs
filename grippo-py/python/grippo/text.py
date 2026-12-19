#  Project:   grippo
#  File:      grippo-py/python/grippo/text.py
#  Purpose:   A log line made safe to print as one line
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""A log line made safe to print as one line."""

from grippo._grippo import text_escape_line_breaks as escape_line_breaks

__all__ = ["escape_line_breaks"]
