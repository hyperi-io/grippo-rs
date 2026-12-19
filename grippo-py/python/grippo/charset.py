#  Project:   grippo
#  File:      grippo-py/python/grippo/charset.py
#  Purpose:   UTF-16 and legacy code pages read as UTF-8, a chunk at a time
#  Language:  Python
#
#  License:   Apache-2.0
#  Copyright: (c) 2026 HYPERI PTY LIMITED

"""UTF-16 and legacy code pages read as text, a chunk at a time.

A `Transcoder` holds an odd UTF-16 byte, half a surrogate pair or the front of a
multi-byte character until the next chunk finishes it, so a read may end
anywhere. `Charset.for_label` finds a charset by its WHATWG label.
"""

from grippo._framing_types import TranscodeError
from grippo._grippo import Charset, Transcoder

__all__ = ["Charset", "TranscodeError", "Transcoder"]
